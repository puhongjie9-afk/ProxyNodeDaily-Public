#!/usr/bin/env python3
"""Collect and deduplicate publicly published proxy subscription entries."""
from __future__ import annotations
import base64
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
import requests

NODE_RE = re.compile(r"(?:vmess|vless|trojan|ss|ssr)://[A-Za-z0-9_+=/@:.,?%#&;!$~-]+", re.I)
SOURCES = [
    {"name": "haiwanai-free-nodes", "url": "https://raw.githubusercontent.com/haiwanai/free-nodes/main/sub.txt"},
    {"name": "735754647-free-nodes", "url": "https://735754647.github.io/Free-Nodes/v2ray.txt"},
]

def parse_nodes(payload: str) -> list[str]:
    text = payload.strip()
    if not NODE_RE.search(text):
        compact = re.sub(r"\s+", "", text)
        if compact and re.fullmatch(r"[A-Za-z0-9+/=]+", compact):
            try:
                decoded = base64.b64decode(compact + "===", validate=False).decode("utf-8", "ignore")
                if decoded:
                    text = decoded
            except Exception:
                pass
    return NODE_RE.findall(text)

def main() -> None:
    checked = datetime.now(timezone.utc).isoformat()
    all_nodes: list[str] = []
    results = []
    for source in SOURCES:
        try:
            response = requests.get(source["url"], timeout=(10, 35),
                                    headers={"User-Agent": "ProxyNodeDaily/2.0"})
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
    Path("subscription.txt").write_text("\n".join(unique) + "\n", encoding="utf-8")
    summary = {
        "checked_at_utc": checked,
        "source_count": len(SOURCES),
        "successful_sources": sum(x["status"] == "ok" for x in results),
        "node_count": len(unique),
        "protocols": sorted({x.split(":", 1)[0].lower() for x in unique}),
        "connectivity_tested": False,
        "sources": results,
        "note": "Public subscription data collected and deduplicated; node connectivity was not tested."
    }
    Path("summary.json").write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with open(__import__("os").environ.get("GITHUB_STEP_SUMMARY", "/dev/null"), "a", encoding="utf-8") as f:
        f.write("## Public subscription collection\n\n")
        f.write(f"- Sources with supported nodes: {summary['successful_sources']}/{len(SOURCES)}\n")
        f.write(f"- Unique nodes collected: {len(unique)}\n")
        f.write(f"- Connectivity: not tested\n")
    print(f"SUCCESS: sources={len(SOURCES)}, successful_sources={summary['successful_sources']}, unique_nodes={len(unique)}; node contents withheld.")

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FAILED: {type(exc).__name__}: {str(exc)[:300]}", file=sys.stderr)
        sys.exit(1)
