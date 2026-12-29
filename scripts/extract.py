#!/usr/bin/env python3
"""Collect public proxy subscriptions and perform TCP reachability checks."""
from __future__ import annotations
import base64
import json
import re
import socket
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit
import requests

NODE_RE = re.compile(r"(?:vmess|vless|trojan|ss|ssr)://[A-Za-z0-9_+=/@:.,?%#&;!$~-]+", re.I)
SOURCES = [
    {"name": "haiwanai-free-nodes", "url": "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.txt"},
    {"name": "735754647-free-nodes", "url": "https://735754647.github.io/Free-Nodes/v2ray.txt"},
]

def b64decode(value: str) -> str:
    value = value.strip()
    value += "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value.encode()).decode("utf-8", "ignore")

def parse_nodes(payload: str) -> list[str]:
    text = payload.strip()
    if not NODE_RE.search(text):
        compact = re.sub(r"\s+", "", text)
        if compact and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
            try:
                decoded = b64decode(compact)
                if decoded:
                    text = decoded
            except Exception:
                pass
    return NODE_RE.findall(text)

def endpoint(node: str) -> tuple[str, int] | None:
    scheme, raw = node.split("://", 1)
    scheme = scheme.lower()
    try:
        if scheme == "vmess":
            data = json.loads(b64decode(raw))
            host, port = str(data.get("add", "")), int(data.get("port", 0))
        elif scheme == "ss":
            body = raw.split("#", 1)[0]
            if "@" not in body:
                decoded = b64decode(body)
                if "@" not in decoded:
                    return None
                body = decoded
            userinfo, address = body.rsplit("@", 1)
            if ":" not in userinfo:
                userinfo = b64decode(userinfo)
            parsed = urlsplit("//" + address)
            host, port = parsed.hostname or "", parsed.port or 0
        elif scheme == "ssr":
            decoded = b64decode(raw.split("/?", 1)[0])
            fields = decoded.split(":")
            host, port = fields[0], int(fields[1])
        else:
            parsed = urlsplit(node)
            host, port = parsed.hostname or "", parsed.port or 0
        if not host or not (1 <= int(port) <= 65535):
            return None
        return host, int(port)
    except (ValueError, TypeError, KeyError, json.JSONDecodeError, UnicodeError):
        return None

def tcp_check(node: str) -> bool | None:
    target = endpoint(node)
    if target is None:
        return None
    try:
        with socket.create_connection(target, timeout=3):
            return True
    except OSError:
        return False

def main() -> None:
    checked = datetime.now(timezone.utc).isoformat()
    all_nodes: list[str] = []
    results = []
    for source in SOURCES:
        try:
            response = requests.get(source["url"], timeout=(10, 35),
                                    headers={"User-Agent": "ProxyNodeDaily/2.1"})
            response.raise_for_status()
            nodes = list(dict.fromkeys(parse_nodes(response.text)))
            all_nodes.extend(nodes)
            results.append({"name": source["name"], "status": "ok" if nodes else "empty_or_unsupported",
                            "node_count": len(nodes)})
        except requests.RequestException as exc:
            results.append({"name": source["name"], "status": "request_failed",
                            "error_type": type(exc).__name__, "node_count": 0})
    unique = list(dict.fromkeys(all_nodes))
    if not unique:
        raise RuntimeError("Both public sources returned no supported nodes")

    reachable = 0
    tested = 0
    unsupported = 0
    with ThreadPoolExecutor(max_workers=32) as pool:
        futures = [pool.submit(tcp_check, node) for node in unique]
        for future in as_completed(futures):
            result = future.result()
            if result is None:
                unsupported += 1
            else:
                tested += 1
                reachable += int(result)

    Path("subscription.txt").write_text("\n".join(unique) + "\n", encoding="utf-8")
    summary = {
        "checked_at_utc": checked,
        "source_count": len(SOURCES),
        "successful_sources": sum(x["status"] == "ok" for x in results),
        "node_count": len(unique),
        "protocols": sorted({x.split(":", 1)[0].lower() for x in unique}),
        "connectivity": {
            "tested": True,
            "method": "TCP port reachability only; proxy authentication and traffic were not tested",
            "tested_nodes": tested,
            "reachable_nodes": reachable,
            "unreachable_nodes": tested - reachable,
            "unsupported_nodes": unsupported,
            "timeout_seconds": 3
        },
        "sources": results,
        "note": "Reachability means only that a TCP connection to the proxy server port succeeded; it does not guarantee usable proxy service."
    }
    Path("summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with open(__import__("os").environ.get("GITHUB_STEP_SUMMARY", "/dev/null"), "a", encoding="utf-8") as f:
        f.write("## Public subscription collection and TCP test\n\n")
        f.write(f"- Sources with supported nodes: {summary['successful_sources']}/{len(SOURCES)}\n")
        f.write(f"- Unique nodes collected: {len(unique)}\n")
        f.write(f"- TCP reachable: {reachable}/{tested}; unsupported: {unsupported}\n")
        f.write("- Note: TCP reachability does not verify proxy authentication or usable traffic.\n")
    print(f"SUCCESS: sources={len(SOURCES)}, unique_nodes={len(unique)}, tcp_reachable={reachable}/{tested}, unsupported={unsupported}; node contents withheld.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAILED: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        sys.exit(1)
