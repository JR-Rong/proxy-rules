#!/usr/bin/env python3
"""Tests for the Shadowrocket / Mihomo proxy config generator."""

from __future__ import annotations

import base64
import json
import subprocess
import sys
import tempfile
import unittest
import urllib.parse
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "generate_proxy_configs.py"
sys.path.insert(0, str(ROOT / "scripts"))

import generate_proxy_configs as gen  # noqa: E402

try:
    import yaml
except ImportError:  # pragma: no cover
    yaml = None


KR_VMESS_JSON = {
    "v": "2",
    "ps": "kr-vmess",
    "add": "kr.example.com",
    "port": "443",
    "id": "11111111-1111-1111-1111-111111111111",
    "aid": "0",
    "scy": "auto",
    "net": "ws",
    "type": "none",
    "host": "kr.example.com",
    "path": "/ws",
    "tls": "tls",
    "sni": "kr.example.com",
}
KR_VMESS = "vmess://" + base64.urlsafe_b64encode(
    json.dumps(KR_VMESS_JSON, separators=(",", ":")).encode()
).decode().rstrip("=")

KR_HY2 = (
    "hysteria2://kr-hy2-secret@kr-hy2.example.com:443"
    "?sni=kr-hy2.example.com&insecure=0#kr-hy2"
)
KR_VLESS_WS = (
    "vless://aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa@kr-ws.example.com:443"
    "?encryption=none&security=tls&sni=kr-ws.example.com&fp=chrome"
    "&type=ws&host=kr-ws.example.com&path=%2Fkr-ws#kr-vless-ws"
)

US_VLESS_REALITY = (
    "vless://22222222-2222-2222-2222-222222222222@us.example.com:443"
    "?encryption=none&flow=xtls-rprx-vision&security=reality"
    "&sni=www.microsoft.com&fp=chrome&pbk=PUBLICKEYVALUE&sid=abcd1234"
    "&type=tcp#us-reality"
)
US_VLESS_GRPC = (
    "vless://33333333-3333-3333-3333-333333333333@us-grpc.example.com:443"
    "?encryption=none&security=tls&sni=grpc.example.com&fp=chrome"
    "&type=grpc&serviceName=GunService#us-grpc"
)
US_VLESS_XHTTP = (
    "vless://44444444-4444-4444-4444-444444444444@us-xhttp.example.com:443"
    "?encryption=none&security=tls&sni=xhttp.example.com"
    "&type=xhttp&path=%2Fxhttp&host=xhttp.example.com#us-xhttp"
)
US_HY2 = "hy2://us-hy2-secret@us-hy2.example.com:8443?sni=us-hy2.example.com#us-hy2"
US_HY2_PIN = (
    "hy2://us-hy2-secret@us-hy2.example.com:8443"
    "?sni=us-hy2.example.com&insecure=0"
    "&pinSHA256=ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
    "#us-hy2-pin"
)
HK_VMESS_JSON = {
    "v": "2",
    "ps": "hk-vmess",
    "add": "hk.example.com",
    "port": "443",
    "id": "55555555-5555-5555-5555-555555555555",
    "aid": "0",
    "scy": "auto",
    "net": "ws",
    "type": "none",
    "host": "hk.example.com",
    "path": "/hk",
    "tls": "tls",
    "sni": "hk.example.com",
}
HK_VMESS = "vmess://" + base64.urlsafe_b64encode(
    json.dumps(HK_VMESS_JSON, separators=(",", ":")).encode()
).decode().rstrip("=")
HK_HY2 = (
    "hysteria2://hk-hy2-secret@hk-hy2.example.com:443"
    "?sni=hk-hy2.example.com&insecure=0#hk-hy2"
)
US_TROJAN = (
    "trojan://trojan-secret@us-trojan.example.com:443"
    "?sni=us-trojan.example.com&allowInsecure=0#us-trojan"
)
US_SS_USERINFO = base64.urlsafe_b64encode(b"aes-256-gcm:ss-secret").decode().rstrip("=")
US_SS = f"ss://{US_SS_USERINFO}@us-ss.example.com:8388#us-ss"
US_SS_LEGACY_PAYLOAD = base64.urlsafe_b64encode(
    b"chacha20-ietf-poly1305:legacy-secret@us-ss-legacy.example.com:8389"
).decode().rstrip("=")
US_SS_LEGACY = f"ss://{US_SS_LEGACY_PAYLOAD}#us-ss-legacy"

KR_TUIC = (
    "tuic://11111111-1111-1111-1111-111111111111:kr%20tuic%3Apass"
    "@kr-tuic.example.com:10443"
    "?congestion_control=bbr&alpn=h3&sni=kr-tuic.example.com"
    "&udp_relay_mode=native&allow_insecure=0&disable_sni=0&reduce_rtt=1"
    "#kr%20tuic"
)
US_TUIC = (
    "tuic://22222222-2222-2222-2222-222222222222:us-tuic-secret"
    "@us-tuic.example.com:10443"
    "?congestion_control=bbr&alpn=h3&sni=us-tuic.example.com"
    "&udp_relay_mode=native&allow_insecure=1&disable_sni=0&reduce_rtt=1"
    "#us-tuic"
)
KR_ANYTLS = (
    "anytls://kr%40anytls%3Asecret@kr-anytls.example.com:8443"
    "?sni=kr-anytls.example.com&insecure=0&alpn=h2%2Chttp%2F1.1&fp=chrome"
    "&idle_session_check_interval=30&idle_session_timeout=30&min_idle_session=1"
    "#kr-anytls"
)
US_ANYTLS = (
    "anytls://us-anytls-secret@us-anytls.example.com:8443"
    "?sni=us-anytls.example.com&insecure=1&allowInsecure=1&alpn=h2%2Chttp%2F1.1"
    "&fp=chrome&idle_session_check_interval=20&idle_session_timeout=40"
    "&min_idle_session=0#us-anytls"
)


def write_lines(path: Path, lines: list[str]) -> None:
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


class ParseShareLinkTests(unittest.TestCase):
    def test_parse_vmess_ws_tls(self):
        proxy = gen.parse_share_link(KR_VMESS)
        self.assertEqual(proxy["type"], "vmess")
        self.assertEqual(proxy["name"], "kr-vmess")
        self.assertEqual(proxy["server"], "kr.example.com")
        self.assertEqual(proxy["port"], 443)
        self.assertEqual(proxy["uuid"], "11111111-1111-1111-1111-111111111111")
        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["network"], "ws")
        self.assertEqual(proxy["ws-opts"]["path"], "/ws")
        self.assertEqual(proxy["ws-opts"]["headers"]["Host"], "kr.example.com")
        self.assertEqual(proxy["servername"], "kr.example.com")

    def test_parse_vless_reality_vision(self):
        proxy = gen.parse_share_link(US_VLESS_REALITY)
        self.assertEqual(proxy["type"], "vless")
        self.assertEqual(proxy["name"], "us-reality")
        self.assertEqual(proxy["uuid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(proxy["flow"], "xtls-rprx-vision")
        self.assertTrue(proxy["tls"])
        self.assertEqual(proxy["servername"], "www.microsoft.com")
        self.assertEqual(proxy["client-fingerprint"], "chrome")
        self.assertEqual(proxy["reality-opts"]["public-key"], "PUBLICKEYVALUE")
        self.assertEqual(proxy["reality-opts"]["short-id"], "abcd1234")
        self.assertEqual(proxy["network"], "tcp")

    def test_parse_vless_ws_grpc_xhttp(self):
        ws = gen.parse_share_link(KR_VLESS_WS)
        self.assertEqual(ws["network"], "ws")
        self.assertEqual(ws["ws-opts"]["path"], "/kr-ws")
        self.assertEqual(ws["ws-opts"]["headers"]["Host"], "kr-ws.example.com")

        grpc = gen.parse_share_link(US_VLESS_GRPC)
        self.assertEqual(grpc["network"], "grpc")
        self.assertEqual(grpc["grpc-opts"]["grpc-service-name"], "GunService")
        self.assertEqual(grpc["servername"], "grpc.example.com")

        xhttp = gen.parse_share_link(US_VLESS_XHTTP)
        self.assertEqual(xhttp["network"], "xhttp")
        self.assertEqual(xhttp["xhttp-opts"]["path"], "/xhttp")
        self.assertEqual(xhttp["xhttp-opts"]["host"], "xhttp.example.com")

    def test_parse_hysteria2_and_hy2(self):
        hy2 = gen.parse_share_link(US_HY2)
        self.assertEqual(hy2["type"], "hysteria2")
        self.assertEqual(hy2["name"], "us-hy2")
        self.assertEqual(hy2["password"], "us-hy2-secret")
        self.assertEqual(hy2["server"], "us-hy2.example.com")
        self.assertEqual(hy2["port"], 8443)
        self.assertEqual(hy2["sni"], "us-hy2.example.com")

        hysteria2 = gen.parse_share_link(KR_HY2)
        self.assertEqual(hysteria2["type"], "hysteria2")
        self.assertEqual(hysteria2["password"], "kr-hy2-secret")

    def test_parse_hysteria2_pin_sha256(self):
        proxy = gen.parse_share_link(US_HY2_PIN)
        self.assertEqual(proxy["type"], "hysteria2")
        self.assertEqual(
            proxy["fingerprint"],
            "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        )
        self.assertFalse(proxy.get("skip-cert-verify", False))

        mixed = gen.parse_share_link(
            "hysteria2://pin-secret@pin.example.com:443"
            "?sni=pin.example.com&insecure=0&PINSHA256=FFEEDDCCBBAA9988#pin-case"
        )
        self.assertEqual(mixed["fingerprint"], "FFEEDDCCBBAA9988")

    def test_parse_trojan(self):
        proxy = gen.parse_share_link(US_TROJAN)
        self.assertEqual(proxy["type"], "trojan")
        self.assertEqual(proxy["password"], "trojan-secret")
        self.assertEqual(proxy["sni"], "us-trojan.example.com")
        self.assertEqual(proxy["server"], "us-trojan.example.com")
        self.assertEqual(proxy["port"], 443)

    def test_parse_ss_sip002_and_legacy(self):
        sip002 = gen.parse_share_link(US_SS)
        self.assertEqual(sip002["type"], "ss")
        self.assertEqual(sip002["cipher"], "aes-256-gcm")
        self.assertEqual(sip002["password"], "ss-secret")
        self.assertEqual(sip002["server"], "us-ss.example.com")
        self.assertEqual(sip002["port"], 8388)
        self.assertEqual(sip002["name"], "us-ss")

        legacy = gen.parse_share_link(US_SS_LEGACY)
        self.assertEqual(legacy["cipher"], "chacha20-ietf-poly1305")
        self.assertEqual(legacy["password"], "legacy-secret")
        self.assertEqual(legacy["server"], "us-ss-legacy.example.com")
        self.assertEqual(legacy["port"], 8389)
        self.assertEqual(legacy["name"], "us-ss-legacy")

    def test_parse_tuic_v5(self):
        proxy = gen.parse_share_link(US_TUIC)
        self.assertEqual(proxy["type"], "tuic")
        self.assertEqual(proxy["name"], "us-tuic")
        self.assertEqual(proxy["uuid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(proxy["password"], "us-tuic-secret")
        self.assertEqual(proxy["server"], "us-tuic.example.com")
        self.assertEqual(proxy["port"], 10443)
        self.assertEqual(proxy["sni"], "us-tuic.example.com")
        self.assertEqual(proxy["alpn"], ["h3"])
        self.assertEqual(proxy["congestion-controller"], "bbr")
        self.assertEqual(proxy["udp-relay-mode"], "native")
        self.assertTrue(proxy["skip-cert-verify"])
        self.assertFalse(proxy["disable-sni"])
        self.assertTrue(proxy["reduce-rtt"])
        self.assertTrue(proxy["udp"])

        encoded = gen.parse_share_link(KR_TUIC)
        self.assertEqual(encoded["name"], "kr tuic")
        self.assertEqual(encoded["password"], "kr tuic:pass")
        self.assertFalse(encoded.get("skip-cert-verify", False))

    def test_parse_anytls(self):
        proxy = gen.parse_share_link(US_ANYTLS)
        self.assertEqual(proxy["type"], "anytls")
        self.assertEqual(proxy["name"], "us-anytls")
        self.assertEqual(proxy["password"], "us-anytls-secret")
        self.assertEqual(proxy["server"], "us-anytls.example.com")
        self.assertEqual(proxy["port"], 8443)
        self.assertEqual(proxy["sni"], "us-anytls.example.com")
        self.assertEqual(proxy["alpn"], ["h2", "http/1.1"])
        self.assertEqual(proxy["client-fingerprint"], "chrome")
        self.assertTrue(proxy["skip-cert-verify"])
        self.assertEqual(proxy["idle-session-check-interval"], 20)
        self.assertEqual(proxy["idle-session-timeout"], 40)
        self.assertEqual(proxy["min-idle-session"], 0)
        self.assertTrue(proxy["udp"])

        encoded = gen.parse_share_link(KR_ANYTLS)
        self.assertEqual(encoded["password"], "kr@anytls:secret")
        self.assertEqual(encoded["sni"], "kr-anytls.example.com")
        self.assertFalse(encoded.get("skip-cert-verify", False))
        self.assertEqual(encoded["idle-session-check-interval"], 30)
        self.assertEqual(encoded["min-idle-session"], 1)

    def test_load_batch_ignores_blank_and_comments(self):
        text = "\n".join(
            [
                "# korea nodes",
                "",
                KR_VMESS,
                "  ",
                f"# {KR_HY2}",
                KR_HY2,
            ]
        )
        proxies = gen.load_batch(text)
        self.assertEqual([item["name"] for item in proxies], ["kr-vmess", "kr-hy2"])


class ChainRelayTests(unittest.TestCase):
    def setUp(self):
        self.kr = gen.load_batch("\n".join([KR_VMESS, KR_HY2, KR_VLESS_WS]))
        self.us = gen.load_batch(
            "\n".join(
                [
                    US_VLESS_REALITY,
                    US_VLESS_GRPC,
                    US_VLESS_XHTTP,
                    US_HY2,
                    US_TROJAN,
                    US_SS,
                ]
            )
        )

    def test_chain_keeps_us_auth_and_sets_dialer_proxy(self):
        bundle = gen.build_bundle(self.kr, self.us, relay_mode="chain")
        relayed = bundle["relayed_us"]
        self.assertEqual(len(relayed), len(self.us))
        reality = next(item for item in relayed if item["origin_name"] == "us-reality")
        self.assertEqual(reality["server"], "us.example.com")
        self.assertEqual(reality["port"], 443)
        self.assertEqual(reality["uuid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(reality["reality-opts"]["public-key"], "PUBLICKEYVALUE")
        self.assertEqual(reality["servername"], "www.microsoft.com")
        self.assertEqual(reality["dialer-proxy"], "首尔中转入口")
        self.assertTrue(reality["name"].startswith("[首尔中转美国]"))

        hy2 = next(item for item in relayed if item["origin_name"] == "us-hy2")
        self.assertEqual(hy2["password"], "us-hy2-secret")
        self.assertEqual(hy2["sni"], "us-hy2.example.com")
        self.assertEqual(hy2["dialer-proxy"], "首尔中转入口")

    def test_chain_warns_when_us_node_is_hy2(self):
        bundle = gen.build_bundle(self.kr, self.us, relay_mode="chain")
        warnings = "\n".join(bundle["warnings"])
        self.assertIn("hy2", warnings.lower())
        self.assertIn("UDP", warnings)

    def test_direct_nodes_are_prefixed(self):
        bundle = gen.build_bundle(self.kr, self.us, relay_mode="chain")
        self.assertTrue(all(item["name"].startswith("[首尔直连]") for item in bundle["direct_kr"]))
        self.assertTrue(all(item["name"].startswith("[直连美国]") for item in bundle["direct_us"]))
        self.assertNotIn("dialer-proxy", bundle["direct_us"][0])


class RealmRelayTests(unittest.TestCase):
    def setUp(self):
        self.kr = gen.load_batch(KR_VMESS)
        self.us = gen.load_batch("\n".join([US_VLESS_REALITY, US_HY2, US_TROJAN, US_SS]))

    def test_realm_rewrites_server_port_and_keeps_auth(self):
        bundle = gen.build_bundle(
            self.kr,
            self.us,
            relay_mode="realm",
            realm_host="kr-relay.example.com",
            realm_port_start=10086,
        )
        relayed = bundle["relayed_us"]
        self.assertEqual(relayed[0]["server"], "kr-relay.example.com")
        self.assertEqual(relayed[0]["port"], 10086)
        self.assertEqual(relayed[0]["uuid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(relayed[0]["reality-opts"]["public-key"], "PUBLICKEYVALUE")
        self.assertEqual(relayed[0]["servername"], "www.microsoft.com")
        self.assertNotIn("dialer-proxy", relayed[0])

        self.assertEqual(relayed[1]["server"], "kr-relay.example.com")
        self.assertEqual(relayed[1]["port"], 10087)
        self.assertEqual(relayed[1]["password"], "us-hy2-secret")
        self.assertEqual(relayed[1]["sni"], "us-hy2.example.com")

        mapping = bundle["realm_mappings"]
        self.assertEqual(
            mapping,
            [
                {
                    "listen_port": 10086,
                    "remote_host": "us.example.com",
                    "remote_port": 443,
                    "name": "us-reality",
                },
                {
                    "listen_port": 10087,
                    "remote_host": "us-hy2.example.com",
                    "remote_port": 8443,
                    "name": "us-hy2",
                },
                {
                    "listen_port": 10088,
                    "remote_host": "us-trojan.example.com",
                    "remote_port": 443,
                    "name": "us-trojan",
                },
                {
                    "listen_port": 10089,
                    "remote_host": "us-ss.example.com",
                    "remote_port": 8388,
                    "name": "us-ss",
                },
            ],
        )

    def test_realm_requires_host(self):
        with self.assertRaises(ValueError):
            gen.build_bundle(self.kr, self.us, relay_mode="realm")

    def test_realm_config_toml(self):
        bundle = gen.build_bundle(
            self.kr,
            self.us,
            relay_mode="realm",
            realm_host="203.0.113.10",
            realm_port_start=10086,
        )
        toml = gen.render_realm_toml(bundle)
        self.assertIn("no_tcp = false", toml)
        self.assertIn("use_udp = true", toml)
        self.assertIn('listen = "0.0.0.0:10086"', toml)
        self.assertIn('remote = "us.example.com:443"', toml)
        self.assertIn('listen = "0.0.0.0:10087"', toml)
        self.assertIn('remote = "us-hy2.example.com:8443"', toml)
        self.assertIn("# us-reality", toml)


class MihomoRenderTests(unittest.TestCase):
    def setUp(self):
        self.kr = gen.load_batch("\n".join([KR_VMESS, KR_HY2]))
        self.us = gen.load_batch("\n".join([US_VLESS_REALITY, US_HY2, US_TROJAN]))

    def _load_yaml(self, text: str):
        if yaml is None:
            self.skipTest("PyYAML is required for structured YAML assertions")
        return yaml.safe_load(text)

    def test_mihomo_yaml_groups_rules_and_chain_dialer(self):
        bundle = gen.build_bundle(self.kr, self.us, relay_mode="chain")
        text = gen.render_mihomo_yaml(bundle)
        self.assertIn("ipv6: false", text)
        self.assertIn("AND,((NETWORK,UDP),(DST-PORT,443)),REJECT", text)
        config = self._load_yaml(text)
        self.assertFalse(config["ipv6"])
        group_names = [group["name"] for group in config["proxy-groups"]]
        for name in ("首尔直连", "首尔中转美国", "直连美国", "PROXY", "首尔中转入口"):
            self.assertIn(name, group_names)
        self.assertTrue(any(name in group_names for name in ("AI", "Google-Cloud-Code")))

        proxy_group = next(group for group in config["proxy-groups"] if group["name"] == "PROXY")
        self.assertEqual(proxy_group["type"], "select")
        self.assertIn("首尔直连", proxy_group["proxies"])
        self.assertIn("首尔中转美国", proxy_group["proxies"])
        self.assertIn("直连美国", proxy_group["proxies"])

        google_group = next(
            group for group in config["proxy-groups"] if group["name"] == "Google-Cloud-Code"
        )
        self.assertEqual(google_group["proxies"][0], "首尔中转美国")

        providers = config["rule-providers"]
        self.assertIn("google-cloud-code", providers)
        self.assertIn("ai-proxy", providers)
        rules = config["rules"]
        gcc_index = next(i for i, rule in enumerate(rules) if "google-cloud-code" in rule)
        ai_index = next(i for i, rule in enumerate(rules) if "ai-proxy" in rule)
        self.assertLess(gcc_index, ai_index)
        self.assertIn("Google-Cloud-Code", rules[gcc_index])

        relayed = [
            proxy
            for proxy in config["proxies"]
            if str(proxy["name"]).startswith("[首尔中转美国]")
        ]
        self.assertTrue(relayed)
        self.assertTrue(all(proxy.get("dialer-proxy") == "首尔中转入口" for proxy in relayed))
        reality = next(proxy for proxy in relayed if "us-reality" in proxy["name"])
        self.assertEqual(reality["server"], "us.example.com")
        self.assertEqual(reality["uuid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(reality["reality-opts"]["public-key"], "PUBLICKEYVALUE")

        provider_blob = json.dumps(providers, ensure_ascii=False)
        self.assertIn("mihomo/rules/google-cloud-code.yaml", provider_blob)
        self.assertIn("mihomo/rules/ai-proxy.yaml", provider_blob)

    def test_mihomo_realm_rewrites_endpoints(self):
        bundle = gen.build_bundle(
            self.kr,
            self.us,
            relay_mode="realm",
            realm_host="kr-relay.example.com",
            realm_port_start=10086,
        )
        config = self._load_yaml(gen.render_mihomo_yaml(bundle))
        relayed = [
            proxy
            for proxy in config["proxies"]
            if str(proxy["name"]).startswith("[首尔中转美国]")
        ]
        self.assertEqual(relayed[0]["server"], "kr-relay.example.com")
        self.assertEqual(relayed[0]["port"], 10086)
        self.assertNotIn("dialer-proxy", relayed[0])
        self.assertEqual(relayed[0]["servername"], "www.microsoft.com")


class ShadowrocketRenderTests(unittest.TestCase):
    def setUp(self):
        self.kr = gen.load_batch("\n".join([KR_VMESS, KR_HY2]))
        self.us = gen.load_batch("\n".join([US_VLESS_REALITY, US_TROJAN, US_SS]))
        self.default_conf = (ROOT / "shadowrocket" / "default.conf").read_text(encoding="utf-8")

    def test_shadowrocket_conf_preserves_template_and_adds_groups(self):
        bundle = gen.build_bundle(self.kr, self.us, relay_mode="chain")
        conf = gen.render_shadowrocket_conf(bundle, self.default_conf)
        self.assertIn("ipv6 = false", conf)
        self.assertIn("AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP", conf)
        self.assertIn("google-cloud-code.txt,PROXY", conf)
        self.assertIn("[Host]", conf)
        self.assertIn("[URL Rewrite]", conf)
        self.assertIn("[Proxy]", conf)
        self.assertIn("[Proxy Group]", conf)
        self.assertIn("PROXY = select, 首尔中转美国, 首尔直连, 直连美国", conf)
        self.assertIn("首尔直连 = ", conf)
        self.assertIn("首尔中转美国 = ", conf)
        self.assertIn("直连美国 = ", conf)
        self.assertIn("= relay, 首尔中转入口,", conf)
        self.assertIn("[首尔直连]", conf)
        self.assertIn("[直连美国]", conf)

    def test_shadowrocket_links_and_base64_subscription_chain(self):
        bundle = gen.build_bundle(self.kr, self.us, relay_mode="chain")
        links = gen.render_share_links(bundle)
        self.assertIn("[首尔直连]", links)
        self.assertIn("[直连美国]", links)
        decoded_names = []
        for line in links.splitlines():
            if not line or line.startswith("#"):
                continue
            fragment = urllib.parse.urlparse(line).fragment
            if line.startswith("vmess://"):
                raw = line[len("vmess://") :]
                raw += "=" * (-len(raw) % 4)
                data = json.loads(base64.urlsafe_b64decode(raw.encode()).decode())
                decoded_names.append(data["ps"])
            else:
                decoded_names.append(urllib.parse.unquote(fragment))
        self.assertTrue(any(name.startswith("[首尔直连]") for name in decoded_names))
        self.assertTrue(any(name.startswith("[直连美国]") for name in decoded_names))

        subscription = gen.render_base64_subscription(bundle)
        decoded = base64.b64decode(subscription.encode()).decode()
        self.assertEqual(decoded.strip(), "\n".join(
            line for line in links.splitlines() if line and not line.startswith("#")
        ))

    def test_shadowrocket_realm_links_rewrite_host_and_keep_sni(self):
        bundle = gen.build_bundle(
            self.kr,
            self.us,
            relay_mode="realm",
            realm_host="kr-relay.example.com",
            realm_port_start=10086,
        )
        links = gen.render_share_links(bundle)
        relay_lines = [
            line
            for line in links.splitlines()
            if line and not line.startswith("#") and "[首尔中转美国]" in urllib.parse.unquote(line)
        ]
        self.assertTrue(relay_lines)
        reality = next(line for line in relay_lines if "vless://" in line)
        parsed = urllib.parse.urlparse(reality)
        self.assertEqual(parsed.hostname, "kr-relay.example.com")
        self.assertEqual(parsed.port, 10086)
        query = urllib.parse.parse_qs(parsed.query)
        self.assertEqual(query["sni"][0], "www.microsoft.com")
        self.assertEqual(query["pbk"][0], "PUBLICKEYVALUE")
        self.assertEqual(
            urllib.parse.unquote(parsed.username),
            "22222222-2222-2222-2222-222222222222",
        )

        conf = gen.render_shadowrocket_conf(bundle, self.default_conf)
        self.assertIn("kr-relay.example.com", conf)
        self.assertIn("10086", conf)
        self.assertNotIn("= relay, 首尔中转入口,", conf)


class TuicAnytlsRelayTests(unittest.TestCase):
    def setUp(self):
        self.kr = gen.load_batch("\n".join([KR_TUIC, KR_ANYTLS, KR_HY2]))
        self.us = gen.load_batch("\n".join([US_TUIC, US_ANYTLS, US_VLESS_REALITY]))
        self.default_conf = (ROOT / "shadowrocket" / "default.conf").read_text(encoding="utf-8")

    def _load_yaml(self, text: str):
        if yaml is None:
            self.skipTest("PyYAML is required for structured YAML assertions")
        return yaml.safe_load(text)

    def test_chain_tuic_anytls_dialer_and_udp_warning(self):
        bundle = gen.build_bundle(self.kr, self.us, relay_mode="chain")
        tuic = next(item for item in bundle["relayed_us"] if item["origin_name"] == "us-tuic")
        anytls = next(item for item in bundle["relayed_us"] if item["origin_name"] == "us-anytls")
        self.assertEqual(tuic["server"], "us-tuic.example.com")
        self.assertEqual(tuic["uuid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(tuic["password"], "us-tuic-secret")
        self.assertEqual(tuic["sni"], "us-tuic.example.com")
        self.assertEqual(tuic["dialer-proxy"], "首尔中转入口")
        self.assertEqual(anytls["password"], "us-anytls-secret")
        self.assertEqual(anytls["sni"], "us-anytls.example.com")
        self.assertEqual(anytls["client-fingerprint"], "chrome")
        self.assertEqual(anytls["dialer-proxy"], "首尔中转入口")
        warnings = "\n".join(bundle["warnings"])
        self.assertIn("tuic", warnings.lower())
        self.assertIn("UDP", warnings)

        config = self._load_yaml(gen.render_mihomo_yaml(bundle))
        mihomo_tuic = next(
            proxy for proxy in config["proxies"] if proxy["name"] == "[首尔中转美国] us-tuic"
        )
        mihomo_anytls = next(
            proxy for proxy in config["proxies"] if proxy["name"] == "[首尔中转美国] us-anytls"
        )
        self.assertEqual(mihomo_tuic["type"], "tuic")
        self.assertEqual(mihomo_tuic["congestion-controller"], "bbr")
        self.assertEqual(mihomo_tuic["udp-relay-mode"], "native")
        self.assertEqual(mihomo_tuic["dialer-proxy"], "首尔中转入口")
        self.assertEqual(mihomo_anytls["type"], "anytls")
        self.assertEqual(mihomo_anytls["idle-session-check-interval"], 20)
        self.assertEqual(mihomo_anytls["dialer-proxy"], "首尔中转入口")

        conf = gen.render_shadowrocket_conf(bundle, self.default_conf)
        self.assertIn("[首尔直连] kr tuic = tuic,", conf)
        self.assertIn("[直连美国] us-anytls = anytls,", conf)
        self.assertIn("[首尔中转美国] us-tuic = relay, 首尔中转入口, [直连美国] us-tuic", conf)

        links = gen.render_share_links(bundle)
        subscription = base64.b64decode(gen.render_base64_subscription(bundle).encode()).decode()
        for blob in (links, subscription):
            self.assertIn("tuic://", blob)
            self.assertIn("anytls://", blob)
            self.assertIn("%5B%E9%A6%96%E5%B0%94%E7%9B%B4%E8%BF%9E%5D", blob)
            self.assertIn("%5B%E7%9B%B4%E8%BF%9E%E7%BE%8E%E5%9B%BD%5D", blob)

    def test_realm_tuic_anytls_rewrite_and_toml(self):
        bundle = gen.build_bundle(
            self.kr,
            self.us,
            relay_mode="realm",
            realm_host="kr-relay.example.com",
            realm_port_start=10086,
        )
        tuic = next(item for item in bundle["relayed_us"] if item["origin_name"] == "us-tuic")
        anytls = next(item for item in bundle["relayed_us"] if item["origin_name"] == "us-anytls")
        self.assertEqual(tuic["server"], "kr-relay.example.com")
        self.assertEqual(tuic["port"], 10086)
        self.assertEqual(tuic["uuid"], "22222222-2222-2222-2222-222222222222")
        self.assertEqual(tuic["password"], "us-tuic-secret")
        self.assertEqual(tuic["sni"], "us-tuic.example.com")
        self.assertNotIn("dialer-proxy", tuic)
        self.assertEqual(anytls["server"], "kr-relay.example.com")
        self.assertEqual(anytls["port"], 10087)
        self.assertEqual(anytls["password"], "us-anytls-secret")
        self.assertEqual(anytls["sni"], "us-anytls.example.com")
        self.assertEqual(anytls["alpn"], ["h2", "http/1.1"])

        toml = gen.render_realm_toml(bundle)
        self.assertIn('remote = "us-tuic.example.com:10443"', toml)
        self.assertIn('remote = "us-anytls.example.com:8443"', toml)
        self.assertIn("use_udp = true", toml)

        config = self._load_yaml(gen.render_mihomo_yaml(bundle))
        mihomo_tuic = next(
            proxy for proxy in config["proxies"] if proxy["name"] == "[首尔中转美国] us-tuic"
        )
        self.assertEqual(mihomo_tuic["server"], "kr-relay.example.com")
        self.assertEqual(mihomo_tuic["port"], 10086)
        self.assertEqual(mihomo_tuic["sni"], "us-tuic.example.com")
        self.assertNotIn("dialer-proxy", mihomo_tuic)

        links = gen.render_share_links(bundle)
        subscription = base64.b64decode(gen.render_base64_subscription(bundle).encode()).decode()
        relay_tuic = next(
            line
            for line in links.splitlines()
            if line.startswith("tuic://") and "kr-relay.example.com:10086" in line
        )
        relay_anytls = next(
            line
            for line in links.splitlines()
            if line.startswith("anytls://") and "kr-relay.example.com:10087" in line
        )
        self.assertIn("sni=us-tuic.example.com", relay_tuic)
        self.assertIn("sni=us-anytls.example.com", relay_anytls)
        self.assertIn("%5B%E9%A6%96%E5%B0%94%E4%B8%AD%E8%BD%AC%E7%BE%8E%E5%9B%BD%5D", relay_tuic)
        self.assertIn(relay_tuic, subscription)
        self.assertIn(relay_anytls, subscription)
        self.assertIn("[首尔直连]", links)
        self.assertIn("[直连美国]", links)
        self.assertIn("[首尔中转美国]", links)

        conf = gen.render_shadowrocket_conf(bundle, self.default_conf)
        self.assertIn("[首尔中转美国] us-tuic = tuic, kr-relay.example.com, 10086", conf)
        self.assertIn("[首尔中转美国] us-anytls = anytls, kr-relay.example.com, 10087", conf)


class CliTests(unittest.TestCase):
    def _run(self, args, stdin=None):
        return subprocess.run(
            [sys.executable, str(SCRIPT), *args],
            input=stdin,
            text=True,
            capture_output=True,
            cwd=str(ROOT),
            check=False,
        )

    def test_cli_file_aliases_and_outputs_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            kr_file = tmp_path / "kr.txt"
            us_file = tmp_path / "us.txt"
            out_dir = tmp_path / "out"
            write_lines(kr_file, ["# kr", KR_VMESS, "", KR_HY2])
            write_lines(us_file, [US_VLESS_REALITY, US_HY2])
            result = self._run(
                [
                    "--relay-file",
                    str(kr_file),
                    "--direct-file",
                    str(us_file),
                    "--output-dir",
                    str(out_dir),
                    "--relay-mode",
                    "chain",
                ]
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertTrue((out_dir / "mihomo.yaml").is_file())
            self.assertTrue((out_dir / "shadowrocket.conf").is_file())
            self.assertTrue((out_dir / "shadowrocket-links.txt").is_file())
            self.assertTrue((out_dir / "shadowrocket-subscription.txt").is_file())
            self.assertFalse((out_dir / "realm-config.toml").exists())
            combined = result.stdout + result.stderr
            self.assertIn("UDP", combined)

            alias = self._run(
                [
                    "--kr-file",
                    str(kr_file),
                    "--us-file",
                    str(us_file),
                    "--output-dir",
                    str(tmp_path / "out-alias"),
                ]
            )
            self.assertEqual(alias.returncode, 0, alias.stderr)
            self.assertTrue((tmp_path / "out-alias" / "mihomo.yaml").is_file())

    def test_cli_realm_writes_toml(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            kr_file = tmp_path / "kr.txt"
            us_file = tmp_path / "us.txt"
            out_dir = tmp_path / "out"
            write_lines(kr_file, [KR_VMESS])
            write_lines(us_file, [US_VLESS_REALITY, US_TROJAN])
            result = self._run(
                [
                    "--kr-file",
                    str(kr_file),
                    "--us-file",
                    str(us_file),
                    "--output-dir",
                    str(out_dir),
                    "--relay-mode",
                    "realm",
                    "--realm-host",
                    "kr-relay.example.com",
                    "--realm-port-start",
                    "10086",
                ]
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            toml = (out_dir / "realm-config.toml").read_text(encoding="utf-8")
            self.assertIn("use_udp = true", toml)
            self.assertIn("no_tcp = false", toml)
            self.assertIn("us.example.com:443", toml)
            yaml_text = (out_dir / "mihomo.yaml").read_text(encoding="utf-8")
            self.assertIn("kr-relay.example.com", yaml_text)
            self.assertIn("10086", yaml_text)
            self.assertIn("首尔", result.stdout)

    def test_cli_interactive_three_stage_input(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp) / "out"
            stdin = "\n".join(
                [
                    "",
                    KR_VMESS,
                    "",
                    US_VLESS_REALITY,
                    US_SS,
                    "",
                ]
            )
            result = self._run(["--output-dir", str(out_dir), "--interactive"], stdin=stdin)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
            links = (out_dir / "shadowrocket-links.txt").read_text(encoding="utf-8")
            self.assertIn("[首尔直连]", links)
            self.assertIn("[直连美国]", links)
            self.assertTrue((out_dir / "mihomo.yaml").is_file())

    def test_cli_five_mode_hk_seoul_us_and_dual_realm(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            hk_file = tmp_path / "hk.txt"
            seoul_file = tmp_path / "seoul.txt"
            us_file = tmp_path / "us.txt"
            write_lines(hk_file, [HK_VMESS, HK_HY2])
            write_lines(seoul_file, [KR_VMESS, KR_HY2])
            write_lines(us_file, [US_VLESS_REALITY, US_HY2_PIN])

            chain_dir = tmp_path / "chain"
            chain = self._run(
                [
                    "--hk-file",
                    str(hk_file),
                    "--seoul-file",
                    str(seoul_file),
                    "--us-file",
                    str(us_file),
                    "--output-dir",
                    str(chain_dir),
                    "--relay-mode",
                    "chain",
                ]
            )
            self.assertEqual(chain.returncode, 0, chain.stderr)
            yaml_text = (chain_dir / "mihomo.yaml").read_text(encoding="utf-8")
            for name in (
                "香港直连",
                "首尔直连",
                "香港中转美国",
                "首尔中转美国",
                "直连美国",
                "香港中转入口",
                "首尔中转入口",
            ):
                self.assertIn(name, yaml_text)
            self.assertIn("dialer-proxy: \"香港中转入口\"", yaml_text)
            self.assertIn("dialer-proxy: \"首尔中转入口\"", yaml_text)
            self.assertIn(
                "fingerprint: \"ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789\"",
                yaml_text,
            )
            conf = (chain_dir / "shadowrocket.conf").read_text(encoding="utf-8")
            self.assertIn(
                "PROXY = select, 香港中转美国, 首尔中转美国, 香港直连, 首尔直连, 直连美国",
                conf,
            )
            self.assertIn(
                "Google-Cloud-Code = select, 香港中转美国, 首尔中转美国, 直连美国, 首尔直连",
                conf,
            )
            self.assertNotIn("Google-Cloud-Code = select, 香港直连", conf)
            links = (chain_dir / "shadowrocket-links.txt").read_text(encoding="utf-8")
            self.assertIn("[香港直连]", links)
            self.assertIn("[首尔直连]", links)
            self.assertIn("[直连美国]", links)
            self.assertIn("pinSHA256=ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789", links)

            realm_dir = tmp_path / "realm"
            realm = self._run(
                [
                    "--hk-file",
                    str(hk_file),
                    "--kr-file",
                    str(seoul_file),
                    "--direct-file",
                    str(us_file),
                    "--output-dir",
                    str(realm_dir),
                    "--relay-mode",
                    "realm",
                    "--hk-realm-host",
                    "hk-relay.example.com",
                    "--hk-realm-port-start",
                    "10086",
                    "--seoul-realm-host",
                    "seoul-relay.example.com",
                    "--seoul-realm-port-start",
                    "10086",
                ]
            )
            self.assertEqual(realm.returncode, 0, realm.stderr)
            self.assertTrue((realm_dir / "realm-hk-config.toml").is_file())
            self.assertTrue((realm_dir / "realm-seoul-config.toml").is_file())
            self.assertFalse((realm_dir / "realm-config.toml").exists())
            hk_toml = (realm_dir / "realm-hk-config.toml").read_text(encoding="utf-8")
            seoul_toml = (realm_dir / "realm-seoul-config.toml").read_text(encoding="utf-8")
            self.assertIn("us.example.com:443", hk_toml)
            self.assertIn("us-hy2.example.com:8443", seoul_toml)
            realm_yaml = (realm_dir / "mihomo.yaml").read_text(encoding="utf-8")
            self.assertIn("hk-relay.example.com", realm_yaml)
            self.assertIn("seoul-relay.example.com", realm_yaml)
            realm_links = (realm_dir / "shadowrocket-links.txt").read_text(encoding="utf-8")
            self.assertIn("[香港中转美国]", realm_links)
            self.assertIn("[首尔中转美国]", realm_links)
            self.assertIn("hk-relay.example.com:10086", realm_links)
            self.assertIn("seoul-relay.example.com:10086", realm_links)


class FiveModeRelayTests(unittest.TestCase):
    def setUp(self):
        self.hk = gen.load_batch("\n".join([HK_VMESS, HK_HY2]))
        self.seoul = gen.load_batch("\n".join([KR_VMESS, KR_HY2]))
        self.us = gen.load_batch("\n".join([US_VLESS_REALITY, US_HY2_PIN]))
        self.default_conf = (ROOT / "shadowrocket" / "default.conf").read_text(encoding="utf-8")

    def _load_yaml(self, text: str):
        if yaml is None:
            self.skipTest("PyYAML is required for structured YAML assertions")
        return yaml.safe_load(text)

    def test_five_mode_chain_prefixes_and_dialers(self):
        bundle = gen.build_bundle(self.hk, self.seoul, self.us, relay_mode="chain")
        self.assertTrue(all(item["name"].startswith("[香港直连]") for item in bundle["direct_hk"]))
        self.assertTrue(all(item["name"].startswith("[首尔直连]") for item in bundle["direct_seoul"]))
        self.assertTrue(all(item["name"].startswith("[直连美国]") for item in bundle["direct_us"]))
        self.assertTrue(all(item["name"].startswith("[香港中转美国]") for item in bundle["relayed_hk"]))
        self.assertTrue(all(item["name"].startswith("[首尔中转美国]") for item in bundle["relayed_seoul"]))
        self.assertTrue(all(item["dialer-proxy"] == "香港中转入口" for item in bundle["relayed_hk"]))
        self.assertTrue(all(item["dialer-proxy"] == "首尔中转入口" for item in bundle["relayed_seoul"]))

        config = self._load_yaml(gen.render_mihomo_yaml(bundle))
        group_names = [group["name"] for group in config["proxy-groups"]]
        for name in (
            "香港直连",
            "首尔直连",
            "香港中转美国",
            "首尔中转美国",
            "直连美国",
            "香港中转入口",
            "首尔中转入口",
            "PROXY",
            "AI",
            "Google-Cloud-Code",
        ):
            self.assertIn(name, group_names)
        proxy_group = next(group for group in config["proxy-groups"] if group["name"] == "PROXY")
        self.assertEqual(
            proxy_group["proxies"][:5],
            ["香港中转美国", "首尔中转美国", "香港直连", "首尔直连", "直连美国"],
        )
        google_group = next(
            group for group in config["proxy-groups"] if group["name"] == "Google-Cloud-Code"
        )
        self.assertEqual(
            google_group["proxies"][:4],
            ["香港中转美国", "首尔中转美国", "直连美国", "首尔直连"],
        )
        self.assertNotEqual(google_group["proxies"][0], "香港直连")
        pinned = next(proxy for proxy in config["proxies"] if proxy["name"] == "[直连美国] us-hy2-pin")
        self.assertEqual(pinned["type"], "hysteria2")
        self.assertEqual(
            pinned["fingerprint"],
            "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
        )

        conf = gen.render_shadowrocket_conf(bundle, self.default_conf)
        self.assertIn("[香港中转美国] us-reality = relay, 香港中转入口, [直连美国] us-reality", conf)
        self.assertIn("[首尔中转美国] us-reality = relay, 首尔中转入口, [直连美国] us-reality", conf)
        links = gen.render_share_links(bundle)
        self.assertIn("[香港直连]", links)
        self.assertIn("[首尔直连]", links)
        self.assertIn("pinSHA256=", links)

    def test_five_mode_realm_rewrites_both_regions(self):
        bundle = gen.build_bundle(
            self.hk,
            self.seoul,
            self.us,
            relay_mode="realm",
            hk_realm_host="hk-relay.example.com",
            hk_realm_port_start=10086,
            kr_realm_host="seoul-relay.example.com",
            kr_realm_port_start=10086,
        )
        hk_relay = bundle["relayed_hk"][0]
        seoul_relay = bundle["relayed_seoul"][0]
        self.assertEqual(hk_relay["server"], "hk-relay.example.com")
        self.assertEqual(hk_relay["port"], 10086)
        self.assertEqual(seoul_relay["server"], "seoul-relay.example.com")
        self.assertEqual(seoul_relay["port"], 10086)
        self.assertEqual(hk_relay["servername"], "www.microsoft.com")
        files = gen.realm_output_files(bundle)
        self.assertEqual(set(files), {"realm-hk-config.toml", "realm-seoul-config.toml"})
        self.assertIn('remote = "us.example.com:443"', files["realm-hk-config.toml"])
        self.assertIn('remote = "us-hy2.example.com:8443"', files["realm-seoul-config.toml"])


class RepoRuleSyncTests(unittest.TestCase):
    def test_google_cloud_code_yaml_matches_shadowrocket_rules(self):
        yaml_path = ROOT / "mihomo" / "rules" / "google-cloud-code.yaml"
        txt_path = ROOT / "shadowrocket" / "google-cloud-code.txt"
        self.assertTrue(yaml_path.is_file())
        yaml_text = yaml_path.read_text(encoding="utf-8")
        self.assertIn("payload:", yaml_text)
        self.assertIn("classical", yaml_text)
        for line in txt_path.read_text(encoding="utf-8").splitlines():
            rule = line.strip()
            if not rule or rule.startswith("#"):
                continue
            self.assertIn(f"- {rule}", yaml_text)


if __name__ == "__main__":
    unittest.main()
