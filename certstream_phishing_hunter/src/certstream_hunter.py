#!/usr/bin/env python3
"""Configurable CertStream / Certificate Transparency phishing-domain triage."""

from __future__ import annotations

import argparse
import asyncio
import csv
import gzip
import ipaddress
import json
import os
import re
import socket
import sys
import time
from pathlib import Path
from urllib.parse import urljoin

ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = ROOT / "config" / "fingerprints.json"
RUNS = ROOT / "runs"
TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title>", re.I | re.S)
META_REFRESH_RE = re.compile(
    rb'<meta[^>]+http-equiv=["\']?refresh["\']?[^>]+content=["\']?[^;]*;\s*url=([^"\'>\s]+)',
    re.I,
)

def config():
    with CONFIG_PATH.open(encoding="utf-8") as fh:
        return json.load(fh)

def read_dump(path):
    opener = gzip.open if str(path).endswith(".gz") else open
    with opener(path, "rt", encoding="utf-8", errors="ignore") as fh:
        for line in fh:
            value = line.strip().lower().rstrip(".")
            if value:
                yield value

def registrable(host):
    host = host.strip().lower().rstrip(".")
    if host.startswith("*."):
        host = host[2:]
    # Lightweight suffix handling; use a full PSL library for production-grade parsing.
    suffixes = ("co.uk", "org.uk", "com.au", "net.au", "co.nz", "com.br", "co.jp")
    for suffix in suffixes:
        if host.endswith("." + suffix):
            bits = host.split(".")
            return ".".join(bits[-3:])
    bits = host.split(".")
    return ".".join(bits[-2:]) if len(bits) >= 2 else host

def scope_match(domain, scope, cfg):
    tld = domain.rsplit(".", 1)[-1]
    keyword_match = any(k.lower() in domain for k in cfg.get("keywords", []))
    tld_match = tld in set(cfg.get("tlds", []))
    return scope == "all" or (scope == "tld" and tld_match) or \
        (scope == "keyword" and keyword_match) or \
        (scope == "both" and (tld_match or keyword_match))

def run_dir(tag):
    path = RUNS / tag
    path.mkdir(parents=True, exist_ok=True)
    return path

def extract(args):
    cfg = config()
    source = Path(args.input)
    if not source.is_file():
        raise SystemExit(f"Input file not found: {source}")
    tag = args.tag or source.name.removesuffix(".gz").removesuffix(".txt")
    outdir = run_dir(tag)
    target = outdir / "candidates.txt"
    seen = set()
    count = 0
    with target.open("w", encoding="utf-8") as out:
        for host in read_dump(source):
            if "/" in host or ":" in host or " " in host:
                continue
            domain = registrable(host)
            if domain not in seen and scope_match(host, args.scope, cfg):
                seen.add(domain)
                out.write(domain + "\n")
                count += 1
            if count and count % 100000 == 0:
                print(f"Candidates retained: {count:,}", flush=True)
    print(f"Extracted {count:,} unique candidates to {target}")

def load_done_csv(path):
    if not path.exists():
        return set()
    done = set()
    with path.open(encoding="utf-8", errors="ignore", newline="") as fh:
        for row in csv.reader(fh):
            if row:
                done.add(row[0])
    return done

async def resolve(args):
    import dns.asyncresolver
    tag = args.tag
    outdir = RUNS / tag
    source = outdir / "candidates.txt"
    if not source.exists():
        raise SystemExit(f"Missing {source}; run extract first.")
    result = outdir / "resolved.csv"
    livefile = outdir / "live.txt"
    done = load_done_csv(result)
    domains = [x.strip() for x in source.read_text(encoding="utf-8").splitlines()
               if x.strip() and x.strip() not in done]
    resolver = dns.asyncresolver.Resolver()
    resolver.timeout = args.timeout
    resolver.lifetime = args.timeout
    sem = asyncio.Semaphore(args.concurrency)
    newfile = not result.exists()
    alive_count = 0
    with result.open("a", newline="", encoding="utf-8") as rf, \
         livefile.open("a", encoding="utf-8") as lf:
        writer = csv.writer(rf)
        if newfile:
            writer.writerow(["domain", "alive", "addresses"])
        async def one(domain):
            nonlocal alive_count
            async with sem:
                alive, addresses = 0, []
                try:
                    answer = await resolver.resolve(domain, "A")
                    addresses = sorted({str(item) for item in answer})
                    alive = int(bool(addresses))
                except Exception:
                    pass
                writer.writerow([domain, alive, ";".join(addresses)])
                if alive:
                    lf.write(domain + "\n")
                    alive_count += 1
        await asyncio.gather(*(one(d) for d in domains))
    print(f"DNS stage complete: {alive_count:,} newly resolved domains.")

def extract_title(body):
    match = TITLE_RE.search(body)
    return re.sub(r"\s+", " ", match.group(1).decode("utf-8", "ignore")).strip()[:160] if match else ""

async def probe(args):
    import aiohttp
    cfg = config()
    outdir = RUNS / args.tag
    source = outdir / "live.txt"
    if not source.exists():
        raise SystemExit(f"Missing {source}; run resolve first.")
    output = outdir / "probe_results.csv"
    hits = outdir / "hits.txt"
    clusters = {}
    done = load_done_csv(output)
    domains = [d.strip() for d in source.read_text(encoding="utf-8").splitlines()
               if d.strip() and d.strip() not in done]
    paths = cfg.get("paths", ["/", "/login"])
    title_markers = [x.lower() for x in cfg.get("title_markers", [])]
    body_markers = [x.lower().encode() for x in cfg.get("body_markers", [])]
    timeout = aiohttp.ClientTimeout(total=args.timeout)
    connector = aiohttp.TCPConnector(limit=args.concurrency, ssl=True)
    sem = asyncio.Semaphore(args.concurrency)
    newfile = not output.exists()
    hit_count = 0
    with output.open("a", newline="", encoding="utf-8") as of, hits.open("a", encoding="utf-8") as hf:
        writer = csv.writer(of)
        if newfile:
            writer.writerow(["domain", "status", "final_url", "title", "title_match",
                             "body_matches", "response_bytes", "resolved_ip", "score"])
        async with aiohttp.ClientSession(timeout=timeout, connector=connector,
                                         headers={"User-Agent": "DefensiveResearchTriage/1.0"}) as session:
            async def one(domain):
                nonlocal hit_count
                async with sem:
                    try:
                        infos = await asyncio.get_running_loop().getaddrinfo(
                            domain, None, type=socket.SOCK_STREAM)
                        ips = sorted({item[4][0] for item in infos})
                    except Exception:
                        ips = []
                    status, final_url, title, size = 0, "", "", 0
                    matched_titles, matched_body = [], []
                    for scheme in ("https", "http"):
                        for path in paths:
                            url = f"{scheme}://{domain}{path}"
                            try:
                                async with session.get(url, allow_redirects=True,
                                                       max_redirects=5) as response:
                                    body = await response.content.read(args.max_bytes)
                                    status = response.status
                                    final_url = str(response.url)
                                    size = len(body)
                                    title = extract_title(body)
                                    low_title = title.lower()
                                    low_body = body.lower()
                                    matched_titles = [m for m in title_markers if m in low_title]
                                    matched_body = [m.decode() for m in body_markers if m in low_body]
                                    if status == 200 and (matched_titles or matched_body):
                                        break
                            except Exception:
                                continue
                        if status == 200 and (matched_titles or matched_body):
                            break
                    score = int(bool(matched_titles)) + int(bool(matched_body))
                    writer.writerow([domain, status, final_url, title,
                                     ";".join(matched_titles), ";".join(matched_body),
                                     size, ";".join(ips), score])
                    for ip in ips:
                        clusters.setdefault(ip, []).append(domain)
                    if score:
                        hf.write(domain + "\n")
                        hit_count += 1
            await asyncio.gather(*(one(d) for d in domains))
    with (outdir / "ip_clusters.csv").open("w", newline="", encoding="utf-8") as cf:
        writer = csv.writer(cf)
        writer.writerow(["ip", "domain_count", "domains"])
        for ip, ds in sorted(clusters.items(), key=lambda x: -len(x[1])):
            if len(ds) > 1:
                writer.writerow([ip, len(ds), ";".join(sorted(set(ds)))])
    print(f"HTTP stage complete: {hit_count:,} new indicator matches.")

async def certscan(args):
    import aiohttp
    from datetime import datetime, timedelta, timezone
    cfg = config()
    terms = cfg.get("certificate_terms", [])
    cutoff = datetime.now(timezone.utc) - timedelta(days=args.days)
    found = set()
    timeout = aiohttp.ClientTimeout(total=30)
    async with aiohttp.ClientSession(timeout=timeout) as session:
        for term in terms:
            url = f"https://crt.sh/?q=%25{term}%25&output=json"
            try:
                async with session.get(url) as resp:
                    if resp.status != 200:
                        print(f"crt.sh returned HTTP {resp.status} for term {term}")
                        continue
                    rows = await resp.json(content_type=None)
                for row in rows:
                    stamp = row.get("not_before", "")[:19]
                    try:
                        issued = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc)
                        if issued < cutoff:
                            continue
                    except ValueError:
                        continue
                    for name in row.get("name_value", "").splitlines():
                        name = name.strip().lower().lstrip("*.")
                        if name and "." in name:
                            found.add(name)
            except Exception as exc:
                print(f"Certificate search failed for {term}: {exc}")
            await asyncio.sleep(1)
    output = Path(args.out)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("".join(d + "\n" for d in sorted(found)), encoding="utf-8")
    print(f"Saved {len(found):,} domains to {output}")

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("extract")
    p.add_argument("--input", required=True)
    p.add_argument("--tag")
    p.add_argument("--scope", choices=["tld", "keyword", "both", "all"], default="tld")
    p.set_defaults(func=extract)
    p = sub.add_parser("resolve")
    p.add_argument("--tag", required=True)
    p.add_argument("--concurrency", type=int, default=50)
    p.add_argument("--timeout", type=float, default=4)
    p.set_defaults(async_func=resolve)
    p = sub.add_parser("probe")
    p.add_argument("--tag", required=True)
    p.add_argument("--concurrency", type=int, default=20)
    p.add_argument("--timeout", type=float, default=8)
    p.add_argument("--max-bytes", type=int, default=262144)
    p.set_defaults(async_func=probe)
    p = sub.add_parser("certscan")
    p.add_argument("--days", type=int, default=7)
    p.add_argument("--out", default="reports/certscan_candidates.txt")
    p.set_defaults(async_func=certscan)
    args = parser.parse_args()
    if hasattr(args, "async_func"):
        asyncio.run(args.async_func(args))
    else:
        args.func(args)

if __name__ == "__main__":
    main()
