#!/usr/bin/env python3
"""Check proxy exit IP classification using sing-box and public IP metadata."""
from __future__ import annotations
import base64
import json
import os
import shutil
import socket
import subprocess
import tarfile
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
import requests

API = "https://api.github.com/repos/SagerNet/sing-box/releases/latest"
IP_API = "http://ip-api.com/batch?fields=status,country,isp,org,as,proxy,hosting,mobile,query"
TIMEOUT = 10

def b64decode(value: str) -> str:
    value = value.strip()
    value += "=" * ((4 - len(value) % 4) % 4)
    return base64.urlsafe_b64decode(value.encode()).decode("utf-8", "strict")

def get_singbox() -> str:
    existing = shutil.which("sing-box")
    if existing:
        return existing
    release_response = requests.get(API, timeout=20, headers={"Accept": "application/vnd.github+json"})
    release_response.raise_for_status()
    release = release_response.json()
    assets = release.get("assets", [])
    asset = next((a for a in assets
                  if "linux-amd64" in a.get("name", "").lower()
                  and a.get("name", "").lower().endswith(".tar.gz")
                  and "sing-box-" in a.get("name", "")), None)
    if not asset:
        names = [a.get("name", "") for a in assets]
        raise RuntimeError("Could not locate Linux amd64 tar.gz asset; assets=" + ", ".join(names[:20]))
    with tempfile.TemporaryDirectory() as td:
        archive = Path(td) / "sing-box.tar.gz"
        with requests.get(asset["browser_download_url"], stream=True, timeout=60) as response:
            response.raise_for_status()
            with archive.open("wb") as out:
                for chunk in response.iter_content(1024 * 1024):
                    if chunk:
                        out.write(chunk)
        with tarfile.open(archive, "r:gz") as tar:
            member = next((m for m in tar.getmembers() if Path(m.name).name == "sing-box" and m.isfile()), None)
            if not member:
                raise RuntimeError("sing-box binary missing from release archive")
            source = tar.extractfile(member)
            if source is None:
                raise RuntimeError("Could not extract sing-box binary")
            target = Path("/tmp/sing-box")
            target.write_bytes(source.read())
            target.chmod(0o755)
            return str(target)

def tls_config(q: dict, server: str, enabled: bool = True) -> dict | None:
    if not enabled:
        return None
    tls = {"enabled": True, "server_name": q.get("sni", [server])[0]}
    fp = q.get("fp", [])
    if fp:
        tls["utls"] = {"enabled": True, "fingerprint": fp[0]}
    if q.get("security", [""])[0] == "reality":
        tls["reality"] = {"enabled": True, "public_key": q.get("pbk", [""])[0],
                          "short_id": q.get("sid", [""])[0]}
    return tls

def parse_node(uri: str) -> dict | None:
    scheme, raw = uri.split("://", 1)
    scheme = scheme.lower()
    if scheme == "vmess":
        data = json.loads(b64decode(raw))
        host, port = str(data.get("add", "")), int(data.get("port", 0))
        out = {"type": "vmess", "tag": "proxy", "server": host, "server_port": port,
               "uuid": str(data["id"]), "security": data.get("scy") or "auto",
               "alter_id": int(data.get("aid", 0))}
        tls_on = str(data.get("tls", "")).lower() in ("tls", "true", "1")
        if tls_on:
            out["tls"] = {"enabled": True, "server_name": data.get("sni") or data.get("host") or host}
        net = str(data.get("net", "tcp")).lower()
        if net == "ws":
            out["transport"] = {"type": "ws", "path": data.get("path") or "/"}
            if data.get("host"):
                out["transport"]["headers"] = {"Host": data["host"]}
        elif net == "grpc":
            out["transport"] = {"type": "grpc", "service_name": data.get("path") or ""}
        return out
    parsed = urlsplit(uri)
    host, port = parsed.hostname, parsed.port
    if not host or not port:
        return None
    q = parse_qs(parsed.query)
    if scheme == "vless":
        out = {"type": "vless", "tag": "proxy", "server": host, "server_port": port,
               "uuid": unquote(parsed.username or ""), "packet_encoding": "xudp"}
        flow = q.get("flow", [])
        if flow and flow[0]:
            out["flow"] = flow[0]
        security = q.get("security", [""])[0]
        tls = tls_config(q, host, security in ("tls", "reality"))
        if tls:
            out["tls"] = tls
    elif scheme == "trojan":
        out = {"type": "trojan", "tag": "proxy", "server": host, "server_port": port,
               "password": unquote(parsed.username or "")}
        tls = tls_config(q, host, True)
        if tls:
            out["tls"] = tls
    elif scheme == "ss":
        body = raw.split("#", 1)[0].split("?", 1)[0]
        if "@" not in body:
            body = b64decode(body)
        userinfo, server = body.rsplit("@", 1)
        if ":" not in userinfo:
            userinfo = b64decode(userinfo)
        method, password = userinfo.split(":", 1)
        addr = urlsplit("//" + server)
        if not addr.hostname or not addr.port:
            return None
        out = {"type": "shadowsocks", "tag": "proxy", "server": addr.hostname,
               "server_port": addr.port, "method": method, "password": unquote(password)}
    else:
        return None
    net = q.get("type", [""])[0]
    if net == "ws":
        headers = {}
        if q.get("host"):
            headers["Host"] = q["host"][0]
        out["transport"] = {"type": "ws", "path": q.get("path", ["/"])[0], "headers": headers}
    elif net == "grpc":
        out["transport"] = {"type": "grpc", "service_name": q.get("serviceName", [""])[0]}
    return out

def choose_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]

def test_exit(uri: str, binary: str) -> dict:
    try:
        outbound = parse_node(uri)
        if not outbound:
            return {"status": "unsupported"}
        port = choose_port()
        config = {"log": {"level": "error"},
                  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
                  "outbounds": [outbound, {"type": "direct", "tag": "direct"}],
                  "route": {"final": "proxy"}}
        with tempfile.TemporaryDirectory() as td:
            cfg = Path(td) / "config.json"
            cfg.write_text(json.dumps(config), encoding="utf-8")
            proc = subprocess.Popen([binary, "run", "-c", str(cfg)], stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            try:
                ready = False
                for _ in range(25):
                    if proc.poll() is not None:
                        break
                    try:
                        with socket.create_connection(("127.0.0.1", port), timeout=0.2):
                            ready = True
                            break
                    except OSError:
                        time.sleep(0.2)
                if not ready:
                    return {"status": "proxy_start_failed"}
                try:
                    response = requests.get("https://api.ipify.org", proxies={
                        "http": f"socks5h://127.0.0.1:{port}",
                        "https": f"socks5h://127.0.0.1:{port}"}, timeout=TIMEOUT)
                    if response.status_code == 200:
                        ip = response.text.strip()
                        # Validate as an IP address before using it in the metadata lookup.
                        socket.inet_pton(socket.AF_INET6 if ":" in ip else socket.AF_INET, ip)
                        return {"status": "exit_obtained", "ip": ip}
                    return {"status": "traffic_failed"}
                except Exception:
                    return {"status": "traffic_failed"}
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    proc.kill()
    except Exception:
        return {"status": "unsupported"}

def classify_ips(results: list[dict]) -> dict:
    records = [x for x in results if x.get("status") == "exit_obtained"]
    ips = list(dict.fromkeys(x["ip"] for x in records))
    metadata = {}
    for start in range(0, len(ips), 100):
        batch = ips[start:start + 100]
        try:
            resp = requests.post(IP_API, json=[{"query": ip} for ip in batch], timeout=25)
            resp.raise_for_status()
            for item in resp.json():
                if item.get("status") == "success":
                    metadata[item.get("query")] = item
        except Exception:
            pass
    high = suspicious = mobile = no_flags = unknown = 0
    for ip in ips:
        item = metadata.get(ip)
        if not item:
            unknown += 1
        elif item.get("proxy") or item.get("hosting"):
            high += 1
        elif item.get("mobile"):
            mobile += 1
        else:
            no_flags += 1
    stats = {
        "unique_exit_ips": len(ips),
        "metadata_checked": len(metadata),
        "proxy_or_hosting_flagged": high,
        "mobile_network_flagged": mobile,
        "no_proxy_hosting_mobile_flags": no_flags,
        "metadata_unavailable": unknown,
        "interpretation": "These are coarse IP-type flags only, not a blacklist, fraud, abuse, or residential-purity score."
    }
    return stats, metadata

def main() -> None:
    summary_path = Path("summary.json")
    summary = json.loads(summary_path.read_text(encoding="utf-8"))
    nodes = [x.strip() for x in Path("subscription.txt").read_text(encoding="utf-8").splitlines() if x.strip()]
    binary = get_singbox()
    results = []
    with ThreadPoolExecutor(max_workers=12) as pool:
        future_nodes = {pool.submit(test_exit, node, binary): node for node in nodes}
        for future in as_completed(future_nodes):
            results.append({**future.result(), "node": future_nodes[future]})
    counts = {}
    for item in results:
        counts[item["status"]] = counts.get(item["status"], 0) + 1
    purity, metadata = classify_ips(results)
    # Keep exactly one node for each distinct exit IP with no proxy, hosting, or mobile flags.
    retained = []
    retained_ips = set()
    for item in results:
        ip = item.get("ip")
        meta = metadata.get(ip) if ip else None
        if not meta or meta.get("proxy") or meta.get("hosting") or meta.get("mobile"):
            continue
        if ip not in retained_ips:
            retained.append(item["node"])
            retained_ips.add(ip)
    Path("subscription.txt").write_text("\n".join(retained) + ("\n" if retained else ""), encoding="utf-8")
    summary["original_node_count"] = len(nodes)
    summary["node_count"] = len(retained)
    summary["purity_check"] = {
        "retained_nodes": len(retained),
        "retained_unique_exit_ips": len(retained_ips),
        "tested": len(nodes),
        "exit_ip_obtained": counts.get("exit_obtained", 0),
        "proxy_start_failed": counts.get("proxy_start_failed", 0),
        "traffic_failed": counts.get("traffic_failed", 0),
        "unsupported": counts.get("unsupported", 0),
        "ip_classification": purity,
        "checked_at_utc": __import__("datetime").datetime.now(__import__("datetime").timezone.utc).isoformat(),
        "warning": "A clean-looking IP classification does not prove a node is safe, private, residential, or free of abuse history."
    }
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print("Purity test complete: " + json.dumps({
        "tested": len(nodes), "exit_ip_obtained": counts.get("exit_obtained", 0),
        "proxy_start_failed": counts.get("proxy_start_failed", 0),
        "traffic_failed": counts.get("traffic_failed", 0),
        "unsupported": counts.get("unsupported", 0),
        "ip_classification": purity,
        "retained_nodes": len(retained),
        "retained_unique_exit_ips": len(retained_ips)
    }, ensure_ascii=False))

if __name__ == "__main__":
    main()
