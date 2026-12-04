# -*- coding: utf-8 -*-
"""
Cloudflare 优选 IP 采集脚本
流程:多源采集 -> 合法性校验(仅 443/80 端口) -> 多轮 TCP 测速
     -> 批量归属地查询 -> 按地区分组排序 -> 写入 ip.txt(总量 ≤ total_limit)
数据源含 CF 官方优选与反代优选(ipdb 高性能 IP 服务、svip-s 等),
不再按 Cloudflare 官方 IP 段过滤,不设固定置顶 IP,全部以实测延迟说话。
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
# 其余端口(8443/2053/8080 等)在部分客户端配置下无 TLS,全部弃用
# ============================================
allowed_ports = {'443', '80'}

# ============================================
# 第三方数据源(无地区标注,归属地走批量 API 查询)
# ============================================
prefer_port = True  # True=带端口的 IP 排在前面
urls = [
    'https://api.uouin.com/cloudflare.html',
    'https://ip.164746.xyz',
    'https://cf.090227.xyz',
    # IPDB 高性能 IP 服务:优选官方 IP(每半小时更新)
    'https://ipdb.api.030101.xyz/?type=bestcf',
]

# GitHub 他人分享的优选 ip.txt 源(已搜索并实测验证)
github_ip_sources = [
    'https://raw.githubusercontent.com/jinshengchan/cf-ips/main/cf-ips.txt',
    'https://raw.githubusercontent.com/gslege/CloudflareIP/main/ip/Cloudflare-IP.txt',
    'https://raw.githubusercontent.com/gg1403506865-cyber/cf-ip-auto/main/ip.txt',
    'https://raw.githubusercontent.com/lu-lingyun/CloudflareST/main/ip.txt',
    'https://raw.githubusercontent.com/wanghuayu666/cf-ips-txt/main/ipTop10.txt',
    'https://raw.githubusercontent.com/wt20230521/wtw20230521/main/best-ips-cf.txt',
]
github_ip_max_per_source = 100  # 每源最多抽取候选数(均匀抽样,避免大文件拖慢测速)

# ============================================
# 地区标注源:按源内地区标签分组,标签优先于注册地归属
# 格式: (url, 默认地区或None, 读超时秒)
# - ipdb bestproxy: 优选反代 IP(每半小时更新),行尾 #国家代码
# - svip-s: SS移动下午更新,带 SG/HK/JP 标签与实测速度
# ============================================
region_tagged_sources = [
    ('https://ipdb.api.030101.xyz/?type=bestproxy&country=true', None, 60),
    ('https://raw.githubusercontent.com/svip-s/cloudflare_ip/refs/heads/main/best_ips.txt', None, 30),
    ('https://raw.githubusercontent.com/gslege/CloudflareIP/main/SG.txt', 'SG', 30),
    ('https://raw.githubusercontent.com/zhuqq96789/CloudflareIP_NEW/main/SG.txt', 'SG', 30),
    ('https://raw.githubusercontent.com/gslege/CloudflareIP/main/More.txt', None, 30),
]
region_tag_keys = {
    'SG': ['sg', 'singapore', '新加坡'],
    'HK': ['hk', 'hong kong', 'hongkong', '香港'],
    'JP': ['jp', 'japan', '日本'],
}
# ipdb 服务响应较慢,单独放宽超时
ipdb_timeout = (10, 60)

# ============================================
# 测速配置
# ============================================
max_workers = 100        # 并发测速线程数
speed_timeout = 2.0      # 单次 TCP 探测超时(秒)
test_rounds = 2          # 探测轮数,取成功轮次的平均延迟
max_latency_limit = 500  # 平均延迟上限(ms),超过则过滤
max_per_region = 30      # 每个地区分组最多保留的条目数
total_limit = 140         # ip.txt 总条目上限(按地区轮转分配)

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
# IP 合法性校验
# ============================================
def normalize_candidate(raw):
    """校验 'IP' 或 'IP:端口': octet 0-255、端口仅 443/80;非法返回 None"""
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


def extract_candidates(text):
    """从文本提取合法 IP(含端口),不做 CF 官方段过滤"""
    result = set()
    for raw in re.findall(ip_pattern, text):
        cand = normalize_candidate(raw)
        if cand:
            result.add(cand)
    return result


# ============================================
# 多源采集
# ============================================
def collect_web_sources():
    candidates = set()
    for url in urls:
        timeout = ipdb_timeout if 'ipdb.api.030101.xyz' in url else (5, 30)
        resp = safe_get(url, timeout=timeout)
        if not resp:
            continue
        found = extract_candidates(resp.text)
        candidates.update(found)
        print(f"✅ 从 {url} 提取有效 IP {len(found)} 个")
    return candidates


def collect_github_ip_sources():
    """抓取 GitHub 他人分享的优选 ip.txt,校验后均匀抽样"""
    candidates = set()
    for url in github_ip_sources:
        resp = safe_get(url)
        if not resp:
            continue
        found = sorted(extract_candidates(resp.text))
        if len(found) > github_ip_max_per_source:
            step = len(found) / github_ip_max_per_source
            found = [found[int(i * step)] for i in range(github_ip_max_per_source)]
        candidates.update(found)
        print(f"✅ 从 {url} 引入 {len(found)} 个候选")
    return candidates


def detect_region(line, default_region):
    """解析行内地区标签:#国家代码 优先,其次关键词,最后默认地区"""
    m = re.search(r'#\s*([A-Za-z]{2})\b', line)
    if m:
        return m.group(1).upper()
    ll = line.lower()
    for cc, keys in region_tag_keys.items():
        if any(k in ll for k in keys):
            return cc
    return default_region


def collect_region_tagged_sources():
    """抓取地区标注源;返回 (候选集合, 裸IP->地区标签),标签用于分组且优先于注册地"""
    candidates = set()
    hints = {}
    for url, default_region, read_timeout in region_tagged_sources:
        timeout = ipdb_timeout if 'ipdb.api.030101.xyz' in url else (5, read_timeout)
        resp = safe_get(url, timeout=timeout)
        if not resp:
            continue
        found = 0
        for line in resp.text.splitlines():
            region = detect_region(line, default_region)
            for raw in re.findall(ip_pattern, line):
                cand = normalize_candidate(raw)
                if cand:
                    candidates.add(cand)
                    if region:
                        hints[cand.split(':')[0]] = region
                    found += 1
        print(f"✅ 从 {url} 引入 {found} 个候选(地区标注源)")
    return candidates, hints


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
            if not region or region.startswith('CF官方'):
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
    # 1. 多源采集
    candidates = collect_web_sources()
    candidates.update(collect_github_ip_sources())
    tagged_cands, hints = collect_region_tagged_sources()
    candidates.update(tagged_cands)

    # 去重:同一 IP 的无端口与 :443 视为同一条目
    dedup = {}
    for a in candidates:
        ip_part = a.split(':')[0]
        key = (ip_part, a.rsplit(':', 1)[1] if ':' in a else '443')
        if key not in dedup or (':' in a and ':' not in dedup[key]):
            dedup[key] = a
    candidates = set(dedup.values())
    print(f"✅ 候选合计 {len(candidates)} 个")

    # 2. 测速
    latencies = test_all(candidates)
    reachable = [a for a in candidates
                 if a in latencies and latencies[a] <= max_latency_limit]
    print(f"✅ 延迟 ≤ {max_latency_limit}ms 的优质候选 {len(reachable)} 个")

    # 3. 归属地:源标签优先,其次缓存,未命中的批量查询
    cache = load_cache()
    bare_ips = {a.split(':')[0] for a in reachable}
    geo = batch_geo_query([ip for ip in bare_ips if ip not in cache and ip not in hints])
    cache.update(geo)

    # 4. 按地区分组 + 排序 + 限量
    grouped = defaultdict(list)
    for addr in reachable:
        ip_part = addr.split(':')[0]
        cc = hints.get(ip_part) or cache.get(ip_part) or 'Unknown'
        grouped[cc].append((addr, latencies[addr]))

    def sort_key(item):
        addr, lat = item
        port_first = (0 if ':' in addr else 1) if prefer_port else 0
        return (port_first, lat)

    # 5. 写入文件:配额按地区轮转分配(每轮各取一条,组内按延迟序),总量 ≤ total_limit
    total_written = 0
    with open("ip.txt", "w", encoding="utf-8") as f:
        budget = total_limit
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

    print("\n🎯 采集完毕!")
    print(f"  - 候选 {len(candidates)} 个,优质在线 {len(reachable)} 个,地区分组 {len(grouped)} 个")
    print(f"  - 共写入 {total_written} 条至 ip.txt(上限 {total_limit},按实测延迟排序)")


if __name__ == '__main__':
    main()