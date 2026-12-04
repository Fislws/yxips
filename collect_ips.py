# -*- coding: utf-8 -*-
"""
Cloudflare 优选 IP 采集脚本
流程:多源采集 -> 合法性校验 + CF 官方 IP 段过滤 -> 多轮 TCP 测速
     -> 批量归属地查询 -> 按国家分组排序 -> 写入 ip.txt
官方懒人 IP(仅 443/80 端口)固定输出在文件最前,永不淘汰;全文件总量受 total_limit 限制。
"""
import requests
import re
import os
import time
import sys
import io
import socket
import ipaddress
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

# ============================================
# 编码与输出兼容性配置 (防止 Windows 控制台 UnicodeEncodeError)
# ============================================
if sys.platform.startswith('win'):
    try:
        sys.stdout.reconfigure(encoding='utf-8')
        sys.stderr.reconfigure(encoding='utf-8')
    except AttributeError:
        sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')
        sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8')

# ============================================
# 端口配置:仅保留 443(HTTPS/TLS)与 80(HTTP)
# 其余官方端口(8443/2053/8080 等)在部分客户端配置下无 TLS,全部弃用
# ============================================
allowed_ports = {'443', '80'}

# ============================================
# 官方懒人 IP("冲在最前面不死 IP",仅 443/80 端口)
# 固定写入 ip.txt 最前面的 CF官方 分组,测速失败也保留
# ============================================
lazy_official_ips = [
    '104.16.0.0', '104.17.0.0', '104.18.0.0', '104.19.0.0',
    '104.20.0.0', '104.21.0.0', '104.22.0.0', '104.24.0.0',
    '104.25.0.0', '104.26.0.0', '104.27.0.0',
    '172.66.0.0', '172.67.0.0', '162.159.0.0',
]
lazy_ports = ['443', '80']
official_group_name = 'CF官方'

# ============================================
# Cloudflare 官方 IP 段(过滤非 CF IP;在线获取失败时使用内置兜底)
# ============================================
only_cloudflare = True
CF_CIDRS_URL = 'https://www.cloudflare.com/ips-v4'
CF_CIDRS_FALLBACK = [
    '173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22',
    '141.101.64.0/18', '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20',
    '197.234.240.0/22', '198.41.128.0/17', '162.158.0.0/15', '104.16.0.0/13',
    '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22',
]

# 参考 gslege/CloudflareIP:从官方 /24 段生成少量样本 IP 补充候选(无端口,默认 443)
official_sample_ranges = [
    '104.16.0.0/24', '104.17.0.0/24', '104.18.0.0/24', '104.19.0.0/24',
    '104.20.0.0/24', '104.21.0.0/24', '104.24.0.0/24', '104.25.0.0/24',
    '104.26.0.0/24', '104.27.0.0/24', '162.159.0.0/24', '172.64.0.0/24',
    '172.65.0.0/24', '172.66.0.0/24', '172.67.0.0/24', '188.114.96.0/24',
    '108.162.192.0/24', '173.245.48.0/24', '141.101.64.0/24', '190.93.240.0/24',
    '198.41.128.0/24', '103.21.244.0/24', '103.22.200.0/24', '103.31.4.0/24',
]
official_sample_count = 3   # 每个 /24 段生成的样本数(.1 ~ .N)

# ============================================
# 第三方数据源
# ============================================
prefer_port = True  # True=带端口的 IP 排在前面
urls = [
    'https://api.uouin.com/cloudflare.html',
    'https://ip.164746.xyz',
    'https://cf.090227.xyz',
]

# 地区标注源(zip/GitHub):实测两个源的 IP 全部为非 Cloudflare 代理节点
# (CF 官方段内命中 0 个),不能作为 CF 优选 IP,默认关闭。
# 如需接受非 CF 节点:enable_region_sources=True 且 only_cloudflare=False
enable_region_sources = False

zip_data_url = "https://zip.cm.edu.kg/all.txt"
zip_target_regions = ["SG", "HK", "US", "AU"]
zip_count_per_region = 20

github_sources = [
    "https://raw.githubusercontent.com/JiangXi9527/CNJX/refs/heads/main/test-ip.txt"
]
github_targets = {
    "SG": 20,
    "JP": 10,
    "HK": 10,
    "Los Angeles": 20,
}
# GitHub 源地区名 -> 国家代码(仅作归属地查询失败时的兜底)
github_region_cc = {"SG": "SG", "JP": "JP", "HK": "HK", "Los Angeles": "US"}

# GitHub 他人分享的优选 ip.txt 源(已搜索并实测验证含有效 CF IP)
github_ip_sources = [
    'https://raw.githubusercontent.com/jinshengchan/cf-ips/main/cf-ips.txt',
    'https://raw.githubusercontent.com/gslege/CloudflareIP/main/ip/Cloudflare-IP.txt',
    'https://raw.githubusercontent.com/gg1403506865-cyber/cf-ip-auto/main/ip.txt',
    'https://raw.githubusercontent.com/lu-lingyun/CloudflareST/main/ip.txt',
    'https://raw.githubusercontent.com/wanghuayu666/cf-ips-txt/main/ipTop10.txt',
    'https://raw.githubusercontent.com/wt20230521/wtw20230521/main/best-ips-cf.txt',
]
github_ip_max_per_source = 100  # 每源最多抽取候选数(均匀抽样,避免大文件拖慢测速)

# 地区标注源:按源内地区标签分组(SG/HK),标签优先于注册地归属
# (CF 任播 IP 注册地恒为美/加,源标签才能体现优选接入地区)
region_tagged_sources = [
    ('https://raw.githubusercontent.com/gslege/CloudflareIP/main/SG.txt', 'SG'),
    ('https://raw.githubusercontent.com/zhuqq96789/CloudflareIP_NEW/main/SG.txt', 'SG'),
    ('https://raw.githubusercontent.com/gslege/CloudflareIP/main/More.txt', None),
]
region_tag_keys = {
    'SG': ['sg', 'singapore', '新加坡'],
    'HK': ['hk', 'hong kong', 'hongkong', '香港'],
}

# ============================================
# 测速配置
# ============================================
max_workers = 100        # 并发测速线程数
speed_timeout = 2.0      # 单次 TCP 探测超时(秒)
test_rounds = 2          # 探测轮数,取成功轮次的平均延迟
max_latency_limit = 500  # 平均延迟上限(ms),超过则过滤(官方懒人 IP 不受限)
max_per_region = 30      # 每个国家分组最多保留的条目数
total_limit = 80         # ip.txt 总条目上限(官方懒人 IP 优先占额,剩余按国家轮转分配)

# ============================================
# 归属地批量查询配置(ip-api 免费批量接口:100 条/次,15 次/分钟)
# ============================================
GEO_BATCH_SIZE = 100
GEO_BATCH_INTERVAL = 4.5  # 批次间隔(秒)

# 旧版 ip.txt 中文地区名 -> 国家代码(用于缓存兼容)
ZH_REGION_CC = [
    ('美国', 'US'), ('新加坡', 'SG'), ('日本', 'JP'),
    ('中国香港', 'HK'), ('香港', 'HK'), ('中国台湾', 'TW'), ('台湾', 'TW'),
    ('澳大利亚', 'AU'), ('加拿大', 'CA'), ('英国', 'GB'), ('德国', 'DE'),
    ('法国', 'FR'), ('韩国', 'KR'), ('荷兰', 'NL'), ('中国', 'CN'),
]

ip_pattern = r'\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?'

# ============================================
# 全局 requests Session(带重试)
# ============================================
session = requests.Session()
retries = Retry(
    total=3,
    backoff_factor=2,
    status_forcelist=[429, 500, 502, 503, 504],
)
adapter = HTTPAdapter(max_retries=retries)
session.mount("https://", adapter)
session.mount("http://", adapter)


def safe_get(url, timeout=(5, 30)):
    """带容错与重试的 GET 请求"""
    try:
        resp = session.get(url, timeout=timeout)
        resp.raise_for_status()
        return resp
    except requests.exceptions.Timeout:
        print(f"⏰ 请求超时: {url}")
    except requests.exceptions.RequestException as e:
        print(f"❌ 请求失败: {url} | 原因: {e}")
    return None


# ============================================
# IP 合法性校验与 CF 段过滤
# ============================================
def normalize_candidate(raw):
    """校验 'IP' 或 'IP:端口': octet 0-255、端口在 13 个官方端口内;非法返回 None"""
    raw = raw.strip().rstrip(':')
    if ':' in raw:
        ip_part, port = raw.rsplit(':', 1)
        if port not in allowed_ports:
            return None
    else:
        ip_part, port = raw, None
    try:
        ipaddress.IPv4Address(ip_part)
    except ValueError:
        return None
    return f"{ip_part}:{port}" if port else ip_part


def load_cf_networks():
    """加载 Cloudflare 官方 IPv4 段(在线优先,失败用内置兜底)"""
    cidrs = CF_CIDRS_FALLBACK
    resp = safe_get(CF_CIDRS_URL, timeout=(5, 15))
    if resp:
        online = [l.strip() for l in resp.text.splitlines() if l.strip()]
        try:
            nets = [ipaddress.ip_network(c) for c in online]
            if nets:
                print(f"✅ 已获取 Cloudflare 官方 IP 段 {len(nets)} 个(在线)")
                return nets
        except ValueError:
            pass
    print(f"⚠️ 使用内置 Cloudflare IP 段兜底({len(cidrs)} 个)")
    return [ipaddress.ip_network(c) for c in cidrs]


def in_cloudflare(ip_part, networks):
    addr = ipaddress.IPv4Address(ip_part)
    return any(addr in net for net in networks)


def extract_candidates(text, networks):
    """从文本提取合法且在 CF 段内的 IP(含端口)"""
    result = set()
    for raw in re.findall(ip_pattern, text):
        cand = normalize_candidate(raw)
        if not cand:
            continue
        if only_cloudflare and not in_cloudflare(cand.split(':')[0], networks):
            continue
        result.add(cand)
    return result


# ============================================
# 多源采集
# ============================================
def collect_web_sources(networks):
    candidates = set()
    for url in urls:
        resp = safe_get(url)
        if not resp:
            continue
        found = extract_candidates(resp.text, networks)
        candidates.update(found)
        print(f"✅ 从 {url} 提取有效 CF IP {len(found)} 个")
    return candidates


def collect_github_ip_sources(networks):
    """抓取 GitHub 他人分享的优选 ip.txt,校验+CF过滤后均匀抽样"""
    candidates = set()
    for url in github_ip_sources:
        resp = safe_get(url)
        if not resp:
            continue
        found = sorted(extract_candidates(resp.text, networks))
        if len(found) > github_ip_max_per_source:
            step = len(found) / github_ip_max_per_source
            found = [found[int(i * step)] for i in range(github_ip_max_per_source)]
        candidates.update(found)
        print(f"✅ 从 {url} 引入 {len(found)} 个候选")
    return candidates


def collect_region_tagged_sources(networks):
    """抓取地区标注源;返回 (候选集合, 裸IP->地区标签),标签用于分组且优先于注册地"""
    candidates = set()
    hints = {}
    for url, default_region in region_tagged_sources:
        resp = safe_get(url)
        if not resp:
            continue
        found = 0
        for line in resp.text.splitlines():
            ll = line.lower()
            region = default_region
            for cc, keys in region_tag_keys.items():
                if any(k in ll for k in keys):
                    region = cc
                    break
            for raw in re.findall(ip_pattern, line):
                cand = normalize_candidate(raw)
                if cand and (not only_cloudflare or in_cloudflare(cand.split(':')[0], networks)):
                    candidates.add(cand)
                    if region:
                        hints[cand.split(':')[0]] = region
                    found += 1
        print(f"✅ 从 {url} 引入 {found} 个候选(地区标注源)")
    return candidates, hints


def collect_region_source(url, region_keys, targets, networks, timeout=(5, 40)):
    """从带地区标注的文本源按地区限量提取;返回 (候选集合, IP->国家代码兜底映射)"""
    hints = {}
    results = {r: [] for r in targets}
    resp = safe_get(url, timeout=timeout)
    if not resp:
        print(f"⚠️ 无法访问 {url},跳过该数据源。")
        return set(), hints
    for line in resp.text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        for region, keys in region_keys.items():
            if region not in targets:
                continue
            if any(k.lower() in stripped.lower() for k in keys):
                if len(results[region]) >= targets[region]:
                    break
                for raw in re.findall(ip_pattern, stripped):
                    cand = normalize_candidate(raw)
                    if cand and (not only_cloudflare or in_cloudflare(cand.split(':')[0], networks)):
                        results[region].append(cand)
                        hints[cand.split(':')[0]] = region
                        break
                break
        if all(len(results[r]) >= targets[r] for r in targets):
            break
    candidates = set()
    for r, ips in results.items():
        print(f"  {r}: {len(ips)} 条")
        candidates.update(ips)
    return candidates, hints


def build_official_samples():
    """参考 All.py:从官方 /24 段生成样本 IP(无端口,默认 443)"""
    samples = set()
    for cidr in official_sample_ranges:
        net = ipaddress.ip_network(cidr)
        base = int(net.network_address)
        for i in range(1, official_sample_count + 1):
            samples.add(str(ipaddress.IPv4Address(base + i)))
    return samples


def build_lazy_official():
    """官方懒人 IP × 443/80 端口"""
    return {f"{ip}:{port}" for ip in lazy_official_ips for port in lazy_ports}


# ============================================
# 多轮 TCP 延迟测试
# ============================================
def test_single(addr, timeout, rounds):
    """对 addr 做 rounds 轮 TCP 探测,返回成功轮次的平均延迟(ms);全失败返回 None"""
    if ':' in addr:
        ip_part, port = addr.rsplit(':', 1)
        port = int(port)
    else:
        ip_part, port = addr, 443
    latencies = []
    for _ in range(rounds):
        start = time.perf_counter()
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.settimeout(timeout)
                sock.connect((ip_part, port))
            latencies.append((time.perf_counter() - start) * 1000)
        except Exception:
            continue
    if not latencies:
        return addr, None
    return addr, sum(latencies) / len(latencies)


def test_all(addrs):
    print(f"⚡ 开始对 {len(addrs)} 个候选进行 {test_rounds} 轮并发测速...")
    latencies = {}
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        futures = [executor.submit(test_single, a, speed_timeout, test_rounds) for a in addrs]
        for future in as_completed(futures):
            addr, lat = future.result()
            if lat is not None:
                latencies[addr] = lat
    print(f"✅ 测速完成,可连通 {len(latencies)} 个")
    return latencies


# ============================================
# 归属地:缓存 + 批量查询
# ============================================
def load_cache():
    """读取历史 ip.txt,建立 裸IP->国家代码 缓存(兼容旧版中文地区名)"""
    cache = {}
    if not os.path.exists("ip.txt"):
        return cache
    with open("ip.txt", "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if '#' not in line:
                continue
            addr, label = line.split('#', 1)
            region = label.rsplit('-', 1)[0].strip()
            if not region or region.startswith(official_group_name):
                continue
            ip_part = addr.split(':')[0]
            if re.fullmatch(r'[A-Za-z]{2}', region):
                cache[ip_part] = region.upper()
            else:
                for prefix, cc in ZH_REGION_CC:
                    if region.startswith(prefix):
                        cache[ip_part] = cc
                        break
    return cache


def batch_geo_query(ip_list):
    """ip-api 批量查询(100 条/次),返回 裸IP->国家代码"""
    result = {}
    todo = sorted(set(ip_list))
    if not todo:
        return result
    print(f"🔍 批量查询 {len(todo)} 个 IP 归属地({(len(todo) + GEO_BATCH_SIZE - 1) // GEO_BATCH_SIZE} 批)...")
    for i in range(0, len(todo), GEO_BATCH_SIZE):
        chunk = todo[i:i + GEO_BATCH_SIZE]
        try:
            resp = session.post(
                "http://ip-api.com/batch",
                params={"fields": "status,countryCode,query", "lang": "zh-CN"},
                json=chunk,
                timeout=(5, 30),
            )
            resp.raise_for_status()
            for item in resp.json():
                if item.get("status") == "success" and item.get("countryCode"):
                    result[item["query"]] = item["countryCode"]
        except Exception as e:
            print(f"❌ 批量归属地查询失败: {e}")
        if i + GEO_BATCH_SIZE < len(todo):
            time.sleep(GEO_BATCH_INTERVAL)
    print(f"✅ 归属地查询成功 {len(result)}/{len(todo)} 个")
    return result


# ============================================
# 主流程
# ============================================
def main():
    networks = load_cf_networks()

    # 1. 多源采集
    candidates = collect_web_sources(networks)
    candidates.update(collect_github_ip_sources(networks))
    tagged_cands, tagged_hints = collect_region_tagged_sources(networks)
    candidates.update(tagged_cands)

    hints = dict(tagged_hints)
    if enable_region_sources:
        print(f"正在从 {zip_data_url} 获取指定地区数据...")
        zip_keys = {
            "SG": ["SG", "Singapore", "新加坡"],
            "JP": ["JP", "Japan", "日本"],
            "HK": ["HK", "Hong Kong", "香港"],
            "US": ["US", "United States", "美国"],
            "AU": ["AU", "Australia", "澳大利亚"],
        }
        zip_cands, zip_hints = collect_region_source(
            zip_data_url, zip_keys,
            {r: zip_count_per_region for r in zip_target_regions}, networks)
        candidates.update(zip_cands)
        hints.update(zip_hints)

        print("正在从 GitHub 源获取多地区 IP...")
        gh_keys = {
            "SG": ["SG", "Singapore", "新加坡"],
            "JP": ["JP", "Japan", "日本"],
            "HK": ["HK", "Hong Kong", "香港"],
            "Los Angeles": ["Los Angeles", "洛杉矶"],
        }
        gh_cands, gh_hints_raw = set(), {}
        for src in github_sources:
            more, more_hints = collect_region_source(src, gh_keys, github_targets, networks)
            gh_cands.update(more)
            gh_hints_raw.update(more_hints)
        candidates.update(gh_cands)
        hints.update({ip: github_region_cc.get(r, r) for ip, r in gh_hints_raw.items()})

    samples = build_official_samples()
    candidates.update(samples)
    print(f"✅ 官方段样本补充 {len(samples)} 个,候选合计 {len(candidates)} 个")

    lazy_addrs = build_lazy_official()

    # 去重:官方懒人 IP 不进地区分组;同一 IP 的无端口与 :443 视为同一条目
    lazy_bare = set(lazy_official_ips)
    dedup = {}
    for a in candidates:
        ip_part = a.split(':')[0]
        if ip_part in lazy_bare:
            continue
        key = (ip_part, a.rsplit(':', 1)[1] if ':' in a else '443')
        if key not in dedup or (':' in a and ':' not in dedup[key]):
            dedup[key] = a
    candidates = set(dedup.values())

    # 2. 测速(官方懒人 IP 一并测速,用于组内排序,但不参与淘汰)
    latencies = test_all(candidates | lazy_addrs)
    reachable = [a for a in candidates
                 if a in latencies and latencies[a] <= max_latency_limit]
    print(f"✅ 延迟 ≤ {max_latency_limit}ms 的优质候选 {len(reachable)} 个")

    # 3. 归属地:缓存优先,未命中的批量查询
    cache = load_cache()
    bare_ips = {a.split(':')[0] for a in reachable} | {a.split(':')[0] for a in lazy_addrs}
    geo = batch_geo_query([ip for ip in bare_ips if ip not in cache and ip not in hints])
    cache.update(geo)

    # 4. 按国家分组 + 排序 + 限量
    grouped = defaultdict(list)
    for addr in reachable:
        ip_part = addr.split(':')[0]
        cc = hints.get(ip_part) or cache.get(ip_part) or 'Unknown'
        grouped[cc].append((addr, latencies[addr]))

    def sort_key(item):
        addr, lat = item
        port_first = (0 if ':' in addr else 1) if prefer_port else 0
        return (port_first, lat)

    # 5. 写入文件:CF官方 分组置顶(全部保留),其余按国家分组
    total_written = 0
    with open("ip.txt", "w", encoding="utf-8") as f:
        port_order = {p: i for i, p in enumerate(lazy_ports)}

        def official_key(addr):
            ip_part, port = addr.rsplit(':', 1)
            lat = latencies.get(addr)
            return (0 if lat is not None else 1,
                    lat if lat is not None else 0,
                    port_order.get(port, 99), ip_part)

        for idx, addr in enumerate(sorted(lazy_addrs, key=official_key), 1):
            cc = cache.get(addr.split(':')[0], 'Unknown')
            f.write(f"{addr}#{official_group_name}-{cc}-{idx}\n")
            total_written += 1
        f.write("\n")

        # 剩余配额按国家轮转分配(每轮各取一条,组内按延迟序),保证总量 ≤ total_limit
        budget = max(0, total_limit - total_written)
        queues = {cc: sorted(grouped[cc], key=sort_key)[:max_per_region]
                  for cc in sorted(grouped.keys())}
        picked = {cc: [] for cc in queues}
        while budget > 0:
            progressed = False
            for cc in queues:
                if budget <= 0:
                    break
                if queues[cc]:
                    picked[cc].append(queues[cc].pop(0))
                    budget -= 1
                    progressed = True
            if not progressed:
                break
        for cc in sorted(picked.keys()):
            for idx, (addr, lat) in enumerate(picked[cc], 1):
                f.write(f"{addr}#{cc}-{idx}\n")
                total_written += 1
            if picked[cc]:
                f.write("\n")

    lazy_online = sum(1 for a in lazy_addrs if a in latencies)
    print("\n🎯 采集完毕!")
    print(f"  - 候选 {len(candidates)} 个 + 官方懒人 {len(lazy_addrs)} 个(在线 {lazy_online})")
    print(f"  - 优质在线候选 {len(reachable)} 个,国家分组 {len(grouped)} 个")
    print(f"  - 共写入 {total_written} 条至 ip.txt(上限 {total_limit},官方懒人 IP 置顶永不淘汰)")


if __name__ == '__main__':
    main()