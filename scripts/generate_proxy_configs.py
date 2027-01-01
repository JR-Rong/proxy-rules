#!/usr/bin/env python3
"""Generate Shadowrocket and Mihomo configs from Korea + US share links.

Python 3 standard library only. Do not commit real share links or generated
configs that contain credentials.
"""

from __future__ import annotations

import argparse
import base64
import copy
import json
import re
import sys
import urllib.parse
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_CONF = REPO_ROOT / "shadowrocket" / "default.conf"
RULE_BASE = "https://raw.githubusercontent.com/JR-Rong/proxy-rules/main/mihomo/rules"
PREFIX_KR = "[直连韩国]"
PREFIX_RELAY = "[韩国中转美国]"
PREFIX_US = "[直连美国]"
GROUP_KR = "直连韩国"
GROUP_RELAY = "韩国中转美国"
GROUP_US = "直连美国"
GROUP_ENTRY = "韩国中转入口"
GROUP_PROXY = "PROXY"
GROUP_AI = "AI"
GROUP_GCC = "Google-Cloud-Code"


def truthy(value):
    return str(value or "").lower() in {"1", "true", "yes", "on"}


def first(query, *keys, default=""):
    for key in keys:
        if key in query and query[key]:
            return query[key][0]
    return default


def split_csv(value):
    return [part for part in str(value or "").split(",") if part]


def b64decode(data: str) -> bytes:
    raw = (data or "").strip()
    raw += "=" * (-len(raw) % 4)
    try:
        return base64.urlsafe_b64decode(raw.encode())
    except Exception:
        return base64.b64decode(raw.encode())


def b64encode_urlsafe(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def unique_name(raw, used, fallback):
    name = urllib.parse.unquote(raw or "").strip() or fallback
    base = re.sub(r"[\r\n\t]+", " ", name).strip() or fallback
    candidate = base
    index = 2
    while candidate in used:
        candidate = f"{base}-{index}"
        index += 1
    used.add(candidate)
    return candidate


def parse_port(parsed):
    if parsed.port is None:
        raise ValueError("missing port")
    return int(parsed.port)


def parse_vmess(url, used):
    raw = url[len("vmess://") :]
    data = json.loads(b64decode(raw).decode())
    name = unique_name(data.get("ps"), used, "vmess")
    proxy = {
        "name": name,
        "origin_name": name,
        "origin_uri": url,
        "type": "vmess",
        "server": data["add"],
        "port": int(data["port"]),
        "uuid": data["id"],
        "alterId": int(data.get("aid") or 0),
        "cipher": data.get("scy") or "auto",
        "udp": True,
        "tls": str(data.get("tls") or "").lower() == "tls",
        "network": data.get("net") or "tcp",
        "vmess_raw": data,
    }
    if data.get("net") == "ws":
        path = data.get("path") or "/"
        if path and not str(path).startswith("/"):
            path = "/" + path
        headers = {}
        if data.get("host"):
            headers["Host"] = data["host"]
        proxy["ws-opts"] = {"path": path}
        if headers:
            proxy["ws-opts"]["headers"] = headers
    if data.get("sni"):
        proxy["servername"] = data["sni"]
    elif data.get("host") and proxy["tls"]:
        proxy["servername"] = data["host"]
    return proxy


def _apply_vless_transport(proxy, query):
    network = proxy["network"]
    if network == "ws":
        path = first(query, "path", default="/")
        path = urllib.parse.unquote(path or "/")
        if path and not path.startswith("/"):
            path = "/" + path
        headers = {}
        host = first(query, "host")
        if host:
            headers["Host"] = host
        proxy["ws-opts"] = {"path": path}
        if headers:
            proxy["ws-opts"]["headers"] = headers
    elif network == "grpc":
        service = first(query, "serviceName", "service-name", "grpc-service-name")
        proxy["grpc-opts"] = {"grpc-service-name": service or "GunService"}
    elif network in {"xhttp", "splithttp"}:
        proxy["network"] = "xhttp"
        path = urllib.parse.unquote(first(query, "path", default="/") or "/")
        opts = {"path": path}
        host = first(query, "host")
        if host:
            opts["host"] = host
        mode = first(query, "mode")
        if mode:
            opts["mode"] = mode
        proxy["xhttp-opts"] = opts
    elif network == "h2":
        path = urllib.parse.unquote(first(query, "path", default="/") or "/")
        opts = {"path": path}
        host = first(query, "host")
        if host:
            opts["host"] = [host]
        proxy["h2-opts"] = opts


def parse_vless(url, used):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query)
    name = unique_name(parsed.fragment, used, "vless")
    security = first(query, "security")
    proxy = {
        "name": name,
        "origin_name": name,
        "origin_uri": url,
        "type": "vless",
        "server": parsed.hostname,
        "port": parse_port(parsed),
        "uuid": urllib.parse.unquote(parsed.username or ""),
        "udp": True,
        "tls": security in {"tls", "reality"},
        "network": first(query, "type", default="tcp") or "tcp",
    }
    flow = first(query, "flow")
    if flow:
        proxy["flow"] = flow
    sni = first(query, "sni", "servername", "serverName")
    if sni:
        proxy["servername"] = sni
    fingerprint = first(query, "fp", "fingerprint")
    if fingerprint:
        proxy["client-fingerprint"] = fingerprint
    alpn = split_csv(first(query, "alpn"))
    if alpn:
        proxy["alpn"] = alpn
    if truthy(first(query, "allowInsecure", "insecure", "allow_insecure")):
        proxy["skip-cert-verify"] = True
    if security == "reality":
        reality_opts = {}
        public_key = first(query, "pbk", "public-key")
        short_id = first(query, "sid", "short-id")
        if public_key:
            reality_opts["public-key"] = public_key
        if short_id:
            reality_opts["short-id"] = short_id
        if reality_opts:
            proxy["reality-opts"] = reality_opts
    _apply_vless_transport(proxy, query)
    return proxy


def parse_hysteria2(url, used):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query)
    name = unique_name(parsed.fragment, used, "hysteria2")
    password = urllib.parse.unquote(parsed.username or "")
    if parsed.password:
        password = urllib.parse.unquote(parsed.password)
        if parsed.username:
            password = (
                urllib.parse.unquote(parsed.username)
                + ":"
                + urllib.parse.unquote(parsed.password)
            )
    proxy = {
        "name": name,
        "origin_name": name,
        "origin_uri": url,
        "type": "hysteria2",
        "server": parsed.hostname,
        "port": parse_port(parsed),
        "password": password,
        "udp": True,
    }
    sni = first(query, "sni")
    if sni:
        proxy["sni"] = sni
    alpn = split_csv(first(query, "alpn"))
    if alpn:
        proxy["alpn"] = alpn
    if truthy(first(query, "insecure", "allowInsecure", "allow_insecure")):
        proxy["skip-cert-verify"] = True
    obfs = first(query, "obfs")
    if obfs:
        proxy["obfs"] = obfs
    obfs_password = first(query, "obfs-password", "obfs_password")
    if obfs_password:
        proxy["obfs-password"] = obfs_password
    return proxy


def parse_trojan(url, used):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query)
    name = unique_name(parsed.fragment, used, "trojan")
    proxy = {
        "name": name,
        "origin_name": name,
        "origin_uri": url,
        "type": "trojan",
        "server": parsed.hostname,
        "port": parse_port(parsed),
        "password": urllib.parse.unquote(parsed.username or ""),
        "udp": True,
        "network": first(query, "type", default="tcp") or "tcp",
    }
    sni = first(query, "sni", "peer", "servername")
    if sni:
        proxy["sni"] = sni
    alpn = split_csv(first(query, "alpn"))
    if alpn:
        proxy["alpn"] = alpn
    if truthy(first(query, "allowInsecure", "insecure", "allow_insecure", "skip-cert-verify")):
        proxy["skip-cert-verify"] = True
    fingerprint = first(query, "fp", "fingerprint")
    if fingerprint:
        proxy["client-fingerprint"] = fingerprint
    if proxy["network"] == "ws":
        path = urllib.parse.unquote(first(query, "path", default="/") or "/")
        headers = {}
        host = first(query, "host")
        if host:
            headers["Host"] = host
        proxy["ws-opts"] = {"path": path}
        if headers:
            proxy["ws-opts"]["headers"] = headers
    elif proxy["network"] == "grpc":
        service = first(query, "serviceName", "service-name")
        proxy["grpc-opts"] = {"grpc-service-name": service or "GunService"}
    return proxy


def optional_int(query, *keys):
    raw = first(query, *keys)
    if raw == "":
        return None
    return int(raw)


def parse_tuic(url, used):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query)
    name = unique_name(parsed.fragment, used, "tuic")
    proxy = {
        "name": name,
        "origin_name": name,
        "origin_uri": url,
        "type": "tuic",
        "server": parsed.hostname,
        "port": parse_port(parsed),
        "uuid": urllib.parse.unquote(parsed.username or ""),
        "password": urllib.parse.unquote(parsed.password or ""),
        "udp": True,
    }
    congestion = first(query, "congestion_control", "congestion-controller")
    if congestion:
        proxy["congestion-controller"] = congestion
    relay = first(query, "udp_relay_mode", "udp-relay-mode")
    if relay:
        proxy["udp-relay-mode"] = relay
    sni = first(query, "sni")
    if sni:
        proxy["sni"] = sni
    alpn = split_csv(urllib.parse.unquote(first(query, "alpn")))
    if alpn:
        proxy["alpn"] = alpn
    if truthy(first(query, "insecure", "allowInsecure", "allow_insecure")):
        proxy["skip-cert-verify"] = True
    if first(query, "disable_sni", "disable-sni") != "":
        proxy["disable-sni"] = truthy(first(query, "disable_sni", "disable-sni"))
    if first(query, "reduce_rtt", "reduce-rtt") != "":
        proxy["reduce-rtt"] = truthy(first(query, "reduce_rtt", "reduce-rtt"))
    fingerprint = first(query, "fp", "client-fingerprint", "fingerprint")
    if fingerprint:
        proxy["client-fingerprint"] = fingerprint
    return proxy


def parse_anytls(url, used):
    parsed = urllib.parse.urlparse(url)
    query = urllib.parse.parse_qs(parsed.query)
    name = unique_name(parsed.fragment, used, "anytls")
    if parsed.password is not None:
        password = urllib.parse.unquote(parsed.password)
    else:
        password = urllib.parse.unquote(parsed.username or "")
    if not password:
        password = first(query, "password", "auth")
    proxy = {
        "name": name,
        "origin_name": name,
        "origin_uri": url,
        "type": "anytls",
        "server": parsed.hostname,
        "port": parse_port(parsed),
        "password": password,
        "udp": True,
    }
    sni = first(query, "sni", "peer")
    if sni:
        proxy["sni"] = sni
    alpn = split_csv(urllib.parse.unquote(first(query, "alpn")))
    if alpn:
        proxy["alpn"] = alpn
    if truthy(first(query, "insecure", "allowInsecure", "allow_insecure")):
        proxy["skip-cert-verify"] = True
    fingerprint = first(query, "fp", "client-fingerprint", "fingerprint")
    if fingerprint:
        proxy["client-fingerprint"] = fingerprint
    idle_check = optional_int(
        query, "idle_session_check_interval", "idle-session-check-interval"
    )
    if idle_check is not None:
        proxy["idle-session-check-interval"] = idle_check
    idle_timeout = optional_int(query, "idle_session_timeout", "idle-session-timeout")
    if idle_timeout is not None:
        proxy["idle-session-timeout"] = idle_timeout
    min_idle = optional_int(query, "min_idle_session", "min-idle-session")
    if min_idle is not None:
        proxy["min-idle-session"] = min_idle
    return proxy


def parse_ss(url, used):
    parsed = urllib.parse.urlparse(url)
    name = unique_name(parsed.fragment, used, "ss")
    userinfo = parsed.username
    host = parsed.hostname
    port = parsed.port
    method = ""
    password = ""
    legacy = False

    if userinfo and host and port:
        decoded_user = urllib.parse.unquote(userinfo)
        if ":" not in decoded_user:
            decoded_user = b64decode(decoded_user).decode()
        method, password = decoded_user.split(":", 1)
    else:
        payload = url[len("ss://") :]
        if "#" in payload:
            payload = payload.split("#", 1)[0]
        if "?" in payload:
            payload = payload.split("?", 1)[0]
        decoded = b64decode(payload).decode()
        legacy = True
        method_pass, _, hostport = decoded.rpartition("@")
        method, password = method_pass.split(":", 1)
        host, _, port_text = hostport.rpartition(":")
        port = int(port_text)

    if not host or not port or not method:
        raise ValueError("invalid ss share link")

    return {
        "name": name,
        "origin_name": name,
        "origin_uri": url,
        "type": "ss",
        "server": host,
        "port": int(port),
        "cipher": method,
        "password": password,
        "udp": True,
        "ss_legacy": legacy,
    }


PARSERS = {
    "vmess": parse_vmess,
    "vless": parse_vless,
    "hysteria2": parse_hysteria2,
    "hy2": parse_hysteria2,
    "trojan": parse_trojan,
    "ss": parse_ss,
    "tuic": parse_tuic,
    "anytls": parse_anytls,
}


def parse_share_link(url, used=None):
    used = used if used is not None else set()
    scheme = urllib.parse.urlparse(url).scheme.lower()
    if scheme not in PARSERS:
        raise ValueError(f"unsupported proxy scheme: {scheme or url}")
    return PARSERS[scheme](url, used)


def iter_share_lines(text):
    for raw in str(text or "").splitlines():
        line = raw.strip()
        if line and not line.startswith("#"):
            yield line


def load_batch(text, used=None):
    used = used if used is not None else set()
    proxies = []
    for line in iter_share_lines(text):
        proxies.append(parse_share_link(line, used))
    return proxies


def load_batch_file(path, used=None):
    return load_batch(Path(path).read_text(encoding="utf-8"), used)


def prefixed_copy(proxy, prefix, used):
    item = copy.deepcopy(proxy)
    origin = proxy.get("origin_name") or proxy["name"]
    item["origin_name"] = origin
    item["name"] = unique_name(f"{prefix} {origin}", used, prefix)
    item.pop("dialer-proxy", None)
    return item


def rewrite_endpoint(proxy, host, port):
    item = copy.deepcopy(proxy)
    item["server"] = host
    item["port"] = int(port)
    if item.get("type") == "vmess" and isinstance(item.get("vmess_raw"), dict):
        raw = dict(item["vmess_raw"])
        raw["add"] = host
        raw["port"] = str(port)
        item["vmess_raw"] = raw
    return item


def share_link_for(proxy):
    origin_uri = proxy.get("origin_uri") or ""
    name = proxy["name"]
    server = proxy["server"]
    port = int(proxy["port"])
    proxy_type = proxy["type"]

    if proxy_type == "vmess":
        raw = dict(proxy.get("vmess_raw") or {})
        if not raw and origin_uri.startswith("vmess://"):
            raw = json.loads(b64decode(origin_uri[len("vmess://") :]).decode())
        raw["ps"] = name
        raw["add"] = server
        raw["port"] = str(port)
        encoded = b64encode_urlsafe(json.dumps(raw, separators=(",", ":"), ensure_ascii=False).encode())
        return "vmess://" + encoded

    if proxy_type == "ss":
        fragment = urllib.parse.quote(name, safe="")
        if proxy.get("ss_legacy"):
            payload = f"{proxy['cipher']}:{proxy['password']}@{server}:{port}"
            return f"ss://{b64encode_urlsafe(payload.encode())}#{fragment}"
        userinfo = b64encode_urlsafe(f"{proxy['cipher']}:{proxy['password']}".encode())
        host = server if ":" not in server else f"[{server}]"
        return f"ss://{userinfo}@{host}:{port}#{fragment}"

    parsed = urllib.parse.urlparse(origin_uri)
    scheme = parsed.scheme or ("hy2" if proxy_type == "hysteria2" else proxy_type)
    username = parsed.username or ""
    password = parsed.password
    host = server if ":" not in str(server) else f"[{server}]"
    auth = username
    if password is not None:
        auth = f"{username}:{password}"
    netloc = f"{auth}@{host}:{port}" if auth else f"{host}:{port}"
    fragment = urllib.parse.quote(name, safe="")
    rebuilt = urllib.parse.urlunparse(
        (scheme, netloc, parsed.path, parsed.params, parsed.query, fragment)
    )
    return rebuilt


def is_udp_protocol(proxy):
    return proxy.get("type") in {"hysteria2", "tuic"}


def build_bundle(
    kr_proxies,
    us_proxies,
    relay_mode="chain",
    realm_host=None,
    realm_port_start=10086,
):
    if not kr_proxies:
        raise ValueError("Batch 1 (Korea / relay entry) has no share links")
    if not us_proxies:
        raise ValueError("Batch 2 (US / direct) has no share links")
    if relay_mode not in {"chain", "realm"}:
        raise ValueError("relay_mode must be chain or realm")
    if relay_mode == "realm" and not realm_host:
        raise ValueError("--realm-host is required when --relay-mode realm")

    used = set()
    direct_kr = [prefixed_copy(item, PREFIX_KR, used) for item in kr_proxies]
    direct_us = [prefixed_copy(item, PREFIX_US, used) for item in us_proxies]
    warnings = []
    realm_mappings = []
    relayed_us = []

    if relay_mode == "chain":
        for item in us_proxies:
            relayed = prefixed_copy(item, PREFIX_RELAY, used)
            relayed["dialer-proxy"] = GROUP_ENTRY
            relayed_us.append(relayed)
            if is_udp_protocol(item):
                warnings.append(
                    f"US node {item['origin_name']} is {item['type']} (UDP/QUIC). "
                    "Client-side chain relay requires a UDP-capable Korea front node; "
                    "otherwise use --relay-mode realm."
                )
    else:
        port = int(realm_port_start)
        for item in us_proxies:
            relayed = prefixed_copy(item, PREFIX_RELAY, used)
            relayed = rewrite_endpoint(relayed, realm_host, port)
            relayed_us.append(relayed)
            realm_mappings.append(
                {
                    "listen_port": port,
                    "remote_host": item["server"],
                    "remote_port": int(item["port"]),
                    "name": item["origin_name"],
                }
            )
            port += 1

    return {
        "relay_mode": relay_mode,
        "realm_host": realm_host,
        "realm_port_start": int(realm_port_start),
        "direct_kr": direct_kr,
        "direct_us": direct_us,
        "relayed_us": relayed_us,
        "realm_mappings": realm_mappings,
        "warnings": warnings,
        "kr_udp_capable": any(is_udp_protocol(item) or item.get("udp") for item in kr_proxies),
    }


def mihomo_proxy(proxy):
    skip = {
        "origin_name",
        "origin_uri",
        "vmess_raw",
        "ss_legacy",
    }
    item = {}
    for key, value in proxy.items():
        if key in skip or value is None:
            continue
        item[key] = copy.deepcopy(value)
    return item


def dump_yaml(value, indent=0):
    pad = "  " * indent
    lines = []

    def scalar(item):
        if isinstance(item, bool):
            return "true" if item else "false"
        if isinstance(item, int):
            return str(item)
        if item is None:
            return "null"
        return json.dumps(str(item), ensure_ascii=False)

    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, (dict, list)):
                if item:
                    lines.append(f"{pad}{key}:")
                    lines.extend(dump_yaml(item, indent + 1))
                else:
                    empty = "{}" if isinstance(item, dict) else "[]"
                    lines.append(f"{pad}{key}: {empty}")
            else:
                lines.append(f"{pad}{key}: {scalar(item)}")
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, dict):
                keys = list(item.keys())
                if not keys:
                    lines.append(f"{pad}- {{}}")
                    continue
                first_key = keys[0]
                first_val = item[first_key]
                if isinstance(first_val, (dict, list)):
                    lines.append(f"{pad}-")
                    lines.extend(dump_yaml(item, indent + 1))
                else:
                    lines.append(f"{pad}- {first_key}: {scalar(first_val)}")
                    rest = {key: item[key] for key in keys[1:]}
                    if rest:
                        lines.extend(dump_yaml(rest, indent + 1))
            elif isinstance(item, list):
                lines.append(f"{pad}-")
                lines.extend(dump_yaml(item, indent + 1))
            else:
                lines.append(f"{pad}- {scalar(item)}")
    else:
        lines.append(f"{pad}{scalar(value)}")
    return lines


def render_mihomo_yaml(bundle):
    proxies = [mihomo_proxy(item) for item in bundle["direct_kr"] + bundle["direct_us"] + bundle["relayed_us"]]
    kr_names = [item["name"] for item in bundle["direct_kr"]]
    us_names = [item["name"] for item in bundle["direct_us"]]
    relay_names = [item["name"] for item in bundle["relayed_us"]]

    proxy_groups = [
        {
            "name": GROUP_ENTRY,
            "type": "select",
            "proxies": kr_names,
        },
        {
            "name": GROUP_KR,
            "type": "fallback",
            "proxies": kr_names,
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
        },
        {
            "name": GROUP_RELAY,
            "type": "fallback",
            "proxies": relay_names,
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
        },
        {
            "name": GROUP_US,
            "type": "fallback",
            "proxies": us_names,
            "url": "https://www.gstatic.com/generate_204",
            "interval": 300,
        },
        {
            "name": GROUP_PROXY,
            "type": "select",
            "proxies": [GROUP_RELAY, GROUP_KR, GROUP_US] + kr_names + relay_names + us_names + ["DIRECT"],
        },
        {
            "name": GROUP_GCC,
            "type": "select",
            "proxies": [GROUP_RELAY, GROUP_PROXY, GROUP_US, GROUP_KR],
        },
        {
            "name": GROUP_AI,
            "type": "select",
            "proxies": [GROUP_RELAY, GROUP_PROXY, GROUP_US, GROUP_KR],
        },
    ]

    providers = {}
    for name in (
        "remote-cn-direct",
        "google-cloud-code",
        "ai-proxy",
        "social-media",
        "china",
    ):
        providers[name] = {
            "type": "http",
            "behavior": "classical",
            "url": f"{RULE_BASE}/{name}.yaml",
            "path": f"./ruleset/{name}.yaml",
            "interval": 86400,
        }

    rules = [
        "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
        "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
        "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
        "IP-CIDR,224.0.0.0/4,DIRECT,no-resolve",
        "IP-CIDR,255.255.255.255/32,DIRECT,no-resolve",
        "IP-CIDR,17.0.0.0/8,DIRECT,no-resolve",
        "IP-CIDR,2620:149::/32,DIRECT,no-resolve",
        "IP-CIDR,2403:300::/32,DIRECT,no-resolve",
        "IP-CIDR,2A01:B740::/32,DIRECT,no-resolve",
        "RULE-SET,remote-cn-direct,DIRECT",
        f"RULE-SET,google-cloud-code,{GROUP_GCC}",
        f"RULE-SET,ai-proxy,{GROUP_AI}",
        f"RULE-SET,social-media,{GROUP_PROXY}",
        "RULE-SET,china,DIRECT",
        f"MATCH,{GROUP_PROXY}",
    ]

    config = {
        "mixed-port": 7890,
        "allow-lan": False,
        "mode": "rule",
        "log-level": "info",
        "ipv6": False,
        "unified-delay": True,
        "tcp-concurrent": True,
        "find-process-mode": "off",
        "profile": {
            "store-selected": True,
            "store-fake-ip": True,
        },
        "dns": {
            "enable": True,
            "listen": "127.0.0.1:1053",
            "ipv6": False,
            "enhanced-mode": "fake-ip",
            "fake-ip-range": "198.18.0.1/16",
            "nameserver": [
                "https://dns.alidns.com/dns-query",
                "https://doh.pub/dns-query",
            ],
            "fallback": [
                "https://dns.google/dns-query",
                "https://cloudflare-dns.com/dns-query",
            ],
            "fake-ip-filter": [
                "*.lan",
                "*.local",
                "localhost.ptlogin2.qq.com",
            ],
        },
        "sniffer": {
            "enable": True,
            "sniff": {
                "HTTP": {
                    "ports": ["80", "8080-8880"],
                    "override-destination": True,
                },
                "TLS": {
                    "ports": ["443", "8443"],
                },
            },
        },
        "proxies": proxies,
        "proxy-groups": proxy_groups,
        "rule-providers": providers,
        "rules": rules,
    }
    header = [
        "# Generated by scripts/generate_proxy_configs.py",
        "# Import this file into Mihomo / Clash Meta.",
        f"# Relay mode: {bundle['relay_mode']}",
        "",
    ]
    return "\n".join(header + dump_yaml(config)) + "\n"


def shadowrocket_proxy_line(proxy):
    name = proxy["name"]
    server = proxy["server"]
    port = proxy["port"]
    proxy_type = proxy["type"]
    parts = []

    if proxy_type == "ss":
        parts = [
            f"{name} = ss, {server}, {port}",
            f"password={proxy['password']}",
            f"method={proxy['cipher']}",
            "udp=1",
        ]
    elif proxy_type == "vmess":
        parts = [
            f"{name} = vmess, {server}, {port}",
            f"password={proxy['uuid']}",
            f"alterId={proxy.get('alterId', 0)}",
            f"method={proxy.get('cipher') or 'auto'}",
            "udp=1",
        ]
        if proxy.get("tls"):
            parts.append("tls=true")
        if proxy.get("servername"):
            parts.append(f"peer={proxy['servername']}")
        if proxy.get("network") == "ws":
            parts.append("obfs=websocket")
            path = (proxy.get("ws-opts") or {}).get("path") or "/"
            parts.append(f"path={path}")
            host = ((proxy.get("ws-opts") or {}).get("headers") or {}).get("Host")
            if host:
                parts.append(f"obfs-host={host}")
                parts.append(f"host={host}")
    elif proxy_type == "vless":
        parts = [
            f"{name} = vless, {server}, {port}",
            f"password={proxy['uuid']}",
            "udp=1",
        ]
        if proxy.get("tls"):
            parts.append("tls=true")
        if proxy.get("servername"):
            parts.append(f"peer={proxy['servername']}")
        if proxy.get("flow") == "xtls-rprx-vision":
            parts.append("xtls=2")
        if proxy.get("client-fingerprint"):
            parts.append(f"fingerprint={proxy['client-fingerprint']}")
        reality = proxy.get("reality-opts") or {}
        if reality:
            parts.append("reality=true")
            if reality.get("public-key"):
                parts.append(f"public-key={reality['public-key']}")
            if reality.get("short-id"):
                parts.append(f"short-id={reality['short-id']}")
        if proxy.get("network") == "ws":
            parts.append("obfs=websocket")
            path = (proxy.get("ws-opts") or {}).get("path") or "/"
            parts.append(f"path={path}")
            host = ((proxy.get("ws-opts") or {}).get("headers") or {}).get("Host")
            if host:
                parts.append(f"obfs-host={host}")
        elif proxy.get("network") == "grpc":
            parts.append("obfs=grpc")
            service = (proxy.get("grpc-opts") or {}).get("grpc-service-name")
            if service:
                parts.append(f"grpc-service-name={service}")
        elif proxy.get("network") == "xhttp":
            parts.append("obfs=xhttp")
            path = (proxy.get("xhttp-opts") or {}).get("path")
            host = (proxy.get("xhttp-opts") or {}).get("host")
            if path:
                parts.append(f"path={path}")
            if host:
                parts.append(f"obfs-host={host}")
        if proxy.get("skip-cert-verify"):
            parts.append("allowInsecure=1")
    elif proxy_type == "trojan":
        parts = [
            f"{name} = trojan, {server}, {port}",
            f"password={proxy['password']}",
            "udp=1",
        ]
        if proxy.get("sni"):
            parts.append(f"peer={proxy['sni']}")
        if proxy.get("skip-cert-verify"):
            parts.append("allowInsecure=1")
        if proxy.get("network") == "ws":
            parts.append("obfs=websocket")
            path = (proxy.get("ws-opts") or {}).get("path") or "/"
            parts.append(f"path={path}")
    elif proxy_type == "hysteria2":
        parts = [
            f"{name} = hysteria2, {server}, {port}",
            f"auth={proxy['password']}",
            "udp=1",
        ]
        if proxy.get("sni"):
            parts.append(f"peer={proxy['sni']}")
        if proxy.get("alpn"):
            parts.append("alpn=" + ",".join(proxy["alpn"]))
        if proxy.get("obfs"):
            parts.append(f"obfs={proxy['obfs']}")
        if proxy.get("obfs-password"):
            parts.append(f"obfsParam={proxy['obfs-password']}")
        if proxy.get("skip-cert-verify"):
            parts.append("allowInsecure=1")
    elif proxy_type == "tuic":
        parts = [
            f"{name} = tuic, {server}, {port}",
            f"user={proxy['uuid']}",
            f"password={proxy['password']}",
            "udp=1",
        ]
        if proxy.get("sni"):
            parts.append(f"peer={proxy['sni']}")
        if proxy.get("alpn"):
            parts.append("alpn=" + ",".join(proxy["alpn"]))
        if proxy.get("skip-cert-verify"):
            parts.append("allowInsecure=1")
    elif proxy_type == "anytls":
        parts = [
            f"{name} = anytls, {server}, {port}",
            f"password={proxy['password']}",
            "udp=1",
        ]
        if proxy.get("sni"):
            parts.append(f"peer={proxy['sni']}")
        if proxy.get("alpn"):
            parts.append("alpn=" + ",".join(proxy["alpn"]))
        if proxy.get("client-fingerprint"):
            parts.append(f"fingerprint={proxy['client-fingerprint']}")
        if proxy.get("skip-cert-verify"):
            parts.append("allowInsecure=1")
    else:
        raise ValueError(f"unsupported Shadowrocket proxy type: {proxy_type}")
    return ", ".join(parts)


def render_shadowrocket_conf(bundle, default_conf):
    lines = default_conf.splitlines()
    insert_at = 0
    for index, line in enumerate(lines):
        if line.strip() == "[Rule]":
            insert_at = index
            break
    else:
        insert_at = len(lines)

    kr_names = [item["name"] for item in bundle["direct_kr"]]
    us_names = [item["name"] for item in bundle["direct_us"]]
    relay_names = [item["name"] for item in bundle["relayed_us"]]

    extra = ["", "[Proxy]"]
    for item in bundle["direct_kr"] + bundle["direct_us"] + (
        bundle["relayed_us"] if bundle["relay_mode"] == "realm" else []
    ):
        extra.append(shadowrocket_proxy_line(item))

    extra.extend(["", "[Proxy Group]"])
    extra.append(f"{GROUP_ENTRY} = select, " + ", ".join(kr_names))
    if bundle["relay_mode"] == "chain":
        for relayed, original in zip(bundle["relayed_us"], bundle["direct_us"]):
            extra.append(f"{relayed['name']} = relay, {GROUP_ENTRY}, {original['name']}")
        extra.append(f"{GROUP_RELAY} = select, " + ", ".join(relay_names))
    else:
        extra.append(f"{GROUP_RELAY} = select, " + ", ".join(relay_names))
    extra.append(f"{GROUP_KR} = select, " + ", ".join(kr_names))
    extra.append(f"{GROUP_US} = select, " + ", ".join(us_names))
    extra.append(f"{GROUP_PROXY} = select, {GROUP_RELAY}, {GROUP_KR}, {GROUP_US}")
    extra.append(f"{GROUP_GCC} = select, {GROUP_RELAY}, {GROUP_PROXY}, {GROUP_US}, {GROUP_KR}")
    extra.append(f"{GROUP_AI} = select, {GROUP_RELAY}, {GROUP_PROXY}, {GROUP_US}, {GROUP_KR}")
    extra.append("")

    output = lines[:insert_at] + extra + lines[insert_at:]
    return "\n".join(output).rstrip() + "\n"


def render_share_links(bundle):
    sections = [
        ("# 直连韩国", bundle["direct_kr"]),
        ("# 直连美国", bundle["direct_us"]),
    ]
    lines = [
        "# Generated by scripts/generate_proxy_configs.py",
        f"# Relay mode: {bundle['relay_mode']}",
        "",
    ]
    for title, items in sections:
        lines.append(title)
        for item in items:
            lines.append(f"# {item['name']}")
            lines.append(share_link_for(item))
        lines.append("")

    if bundle["relay_mode"] == "realm":
        lines.append("# 韩国中转美国 (realm)")
        for item in bundle["relayed_us"]:
            lines.append(f"# {item['name']}")
            lines.append(share_link_for(item))
        lines.append("")
    else:
        lines.append(
            "# 韩国中转美国：请导入 shadowrocket.conf，使用 [Proxy Group] 里的 relay 链。"
            " Shadowrocket 分享链接本身不携带链式中转参数。"
        )
        for item in bundle["relayed_us"]:
            lines.append(f"# {item['name']}  (relay group in shadowrocket.conf)")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def subscription_payload_lines(bundle):
    links = []
    for item in bundle["direct_kr"] + bundle["direct_us"]:
        links.append(share_link_for(item))
    if bundle["relay_mode"] == "realm":
        for item in bundle["relayed_us"]:
            links.append(share_link_for(item))
    return links


def render_base64_subscription(bundle):
    payload = "\n".join(subscription_payload_lines(bundle)) + "\n"
    return base64.b64encode(payload.encode()).decode() + "\n"


def render_realm_toml(bundle):
    if bundle["relay_mode"] != "realm":
        raise ValueError("realm config is only generated for --relay-mode realm")
    lines = [
        "# Generated by scripts/generate_proxy_configs.py",
        "# Copy this file to the Korea relay server and run: realm -c config.toml",
        "# Open the listen ports on the Korea firewall / security group.",
        "",
        "[log]",
        'level = "warn"',
        "",
        "[network]",
        "no_tcp = false",
        "use_udp = true",
        "",
    ]
    for mapping in bundle["realm_mappings"]:
        lines.append(f"# {mapping['name']}")
        lines.append("[[endpoints]]")
        lines.append(f'listen = "0.0.0.0:{mapping["listen_port"]}"')
        lines.append(f'remote = "{mapping["remote_host"]}:{mapping["remote_port"]}"')
        lines.append("")
    return "\n".join(lines)


def read_interactive_batch(prompt, stdin):
    print(prompt, file=sys.stderr)
    lines = []
    while True:
        line = stdin.readline()
        if line == "":
            break
        if line.strip() == "":
            if lines:
                break
            continue
        lines.append(line.rstrip("\n"))
    return "\n".join(lines)


def write_outputs(bundle, output_dir, default_conf_text):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "mihomo.yaml": render_mihomo_yaml(bundle),
        "shadowrocket.conf": render_shadowrocket_conf(bundle, default_conf_text),
        "shadowrocket-links.txt": render_share_links(bundle),
        "shadowrocket-subscription.txt": render_base64_subscription(bundle),
    }
    if bundle["relay_mode"] == "realm":
        files["realm-config.toml"] = render_realm_toml(bundle)
    written = []
    for name, content in files.items():
        path = output_dir / name
        path.write_text(content, encoding="utf-8")
        written.append(path)
    return written


def print_summary(bundle, written):
    print(f"Relay mode: {bundle['relay_mode']}")
    print(f"直连韩国: {len(bundle['direct_kr'])}  nodes")
    print(f"直连美国: {len(bundle['direct_us'])}  nodes")
    print(f"韩国中转美国: {len(bundle['relayed_us'])}  nodes")
    print("Wrote:")
    for path in written:
        print(f"  {path}")
    if bundle["relay_mode"] == "chain":
        print(
            "Chain mode needs no Korea server setup. "
            "Mihomo uses dialer-proxy; Shadowrocket uses relay groups in shadowrocket.conf."
        )
        print(
            "Import shadowrocket.conf for chain relay. "
            "Share links / Base64 subscription contain 直连韩国 and 直连美国 nodes."
        )
    else:
        print(
            "Realm mode: copy realm-config.toml to the Korea server, "
            "run `realm -c realm-config.toml`, and open the listen ports."
        )
        print(
            "The generator only writes the config; realm itself must be installed "
            "and started on the Korea machine."
        )
    for warning in bundle["warnings"]:
        print(f"WARNING: {warning}", file=sys.stderr)


def build_parser():
    parser = argparse.ArgumentParser(
        description="Generate Shadowrocket and Mihomo configs for Korea / US / relay modes."
    )
    parser.add_argument("--relay-file", "--kr-file", dest="kr_file", help="Batch 1: Korea share links")
    parser.add_argument("--direct-file", "--us-file", dest="us_file", help="Batch 2: US share links")
    parser.add_argument(
        "--relay-mode",
        choices=("chain", "realm"),
        default="chain",
        help="chain = client-side dialer/relay (default); realm = Korea port forward",
    )
    parser.add_argument("--realm-host", help="Korea IP or domain for --relay-mode realm")
    parser.add_argument("--realm-port-start", type=int, default=10086)
    parser.add_argument("--output-dir", default="output")
    parser.add_argument(
        "--interactive",
        action="store_true",
        help="Read Batch 1 then Batch 2 from stdin / prompts",
    )
    parser.add_argument(
        "--shadowrocket-template",
        default=str(DEFAULT_CONF),
        help="Shadowrocket template conf (default: shadowrocket/default.conf)",
    )
    return parser


def main(argv=None):
    parser = build_parser()
    args = parser.parse_args(argv)
    used = set()

    need_interactive = args.interactive or not (args.kr_file and args.us_file)
    if args.kr_file and args.us_file:
        kr_proxies = load_batch_file(args.kr_file, used)
        us_proxies = load_batch_file(args.us_file, used)
    elif need_interactive:
        stdin = sys.stdin
        kr_text = read_interactive_batch(
            "Batch 1 / 中转 / 韩国入口：粘贴分享链接，每行一条，空行结束：",
            stdin,
        )
        us_text = read_interactive_batch(
            "Batch 2 / 直连 / 美国节点：粘贴分享链接，每行一条，空行结束：",
            stdin,
        )
        kr_proxies = load_batch(kr_text, used)
        us_proxies = load_batch(us_text, used)
    else:
        parser.error("provide --kr-file/--us-file (or --relay-file/--direct-file), or use --interactive")

    bundle = build_bundle(
        kr_proxies,
        us_proxies,
        relay_mode=args.relay_mode,
        realm_host=args.realm_host,
        realm_port_start=args.realm_port_start,
    )
    template = Path(args.shadowrocket_template).read_text(encoding="utf-8")
    written = write_outputs(bundle, args.output_dir, template)
    print_summary(bundle, written)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:  # noqa: BLE001
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(1)
