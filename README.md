# proxy-rules

影子火箭（Shadowrocket）与 mihomo 的规则集与配置模板，集中版本化管理。

## 目录

```text
shadowrocket/
  default.conf            # 完整配置模板（General / Rule / Host / URL Rewrite）
  ai-proxy.txt            # AI 服务规则集（Google、OpenAI 等）
  google-cloud-code.txt   # Antigravity / Cloud Code API 专用规则集（新增）
  social-media.txt        # 境外社媒规则集
  china.txt               # 中国大陆直连规则集
  remote-cn-direct.txt    # 远程桌面/远控直连规则集
mihomo/
  rules/*.yaml            # mihomo 对应规则集
  deploy-mihomo.sh        # 部署脚本
scripts/
  generate_proxy_configs.py  # 从香港/首尔/美国分享链接生成五模式配置
docs/
  generate-proxy-configs.md  # 生成脚本用法与导入说明
```

## 生成五模式配置

把香港、首尔、美国三批分享链接交给生成脚本，即可得到 Shadowrocket 与 Mihomo 的一键导入配置，覆盖 **香港直连**、**首尔直连**、**香港中转美国**、**首尔中转美国**、**直连美国**。香港或首尔可以只提供其中一批。

```bash
python3 scripts/generate_proxy_configs.py --interactive
```

文件输入、`--relay-mode chain|realm`、以及 Shadowrocket / Mihomo 导入步骤见 [docs/generate-proxy-configs.md](docs/generate-proxy-configs.md)。

`chain` 模式不用改香港或首尔服务器。`realm` 模式需要把生成的 realm TOML 放到对应的香港 / 首尔机器上运行 realm，并放行对应端口。

## 一、关于「fallback」

Shadowrocket macOS 版把 fallback 放在**两处**，容易混淆：

1. **全局开关**：`Home → Global Routing → Enable Fallback`
   - 文案："If the current server is unavailable, Shadowrocket will try to use another available server."
   - 本机实测**已经开启**（2026-12-10）。它只在当前服务器不可用时，自动换到另一台可用服务器。
2. **配置级策略组**（`[Proxy Group]` / mihomo `proxy-groups`）：把多个节点编成 fallback 组，按顺序健康检查。

因此要稳定 Google API：

- 规则层：把 Google 域名交给同一策略（本仓库 `google-cloud-code.txt` + `ai-proxy.txt`）。
- 节点层：**至少要有两台健康服务器**，全局 Fallback 才有意义；只有一台时开关等于形同虚设。
- 不要在配置里用 `url-test` 频繁切节点：切换瞬间可能中断正在进行的 TLS 流。

### 检查步骤

1. `Home → Global Routing`，确认 **Enable Fallback** 为开。
2. 确认 `Data → Servers` 里至少有两台可用服务器（只有一台时请先补备用节点）。
3. `Settings → Tunnel` 内可调 TUN，DNS 在配置的 `[General] dns-server` 中。

## 二、本次变更

- 新增 `mihomo/rules/google-cloud-code.yaml`：与 `shadowrocket/google-cloud-code.txt` 对齐。
- 新增 `scripts/generate_proxy_configs.py`：从韩国 / 美国分享链接生成三模式配置。
- 新增 `shadowrocket/google-cloud-code.txt`：覆盖 Antigravity CLI 使用的
  `daily-cloudcode-pa.googleapis.com`、`cloudcode-pa.googleapis.com`、`aicode.googleapis.com`、
  `play.googleapis.com`、`generativelanguage.googleapis.com` 等入口。
- `default.conf` 在 `ai-proxy` 之前插入该规则集（策略 `PROXY`），确保先命中。
- `default.conf` 关闭 IPv6（`ipv6 = false`）：本机无全局 IPv6，避免 AAAA 解析后回退造成额外握手失败。
- 保留 `AND,((PROTOCOL,UDP),(DEST-PORT,443)),REJECT-NO-DROP`：禁用 QUIC/HTTP3，避免 UDP 出口不一致导致的偶发失败。

## 三、稳定性建议（配套）

1. **固定节点，不要 url-test/轮询**；用 Fallback，组内只放稳定节点。
2. **DNS 用加密解析**（DoH/DoT，如 `https://dns.google/dns-query`）；明文 `8.8.8.8` 在国内网络易被污染/丢包。
3. **TUN MTU 调到 1400**（不行再试 1280），减少路径 MTU 黑洞导致的 TLS 重置。
4. 避免与其他 VPN / 远程控制软件（ToDesk 等）的网络过滤叠加。
5. 若仍遇到 503，把失败时间与节点记录下来：多为出口 IP 被 Google 限流，换独享固定 IP 最有效。

## 四、应用方式

- 规则集文件（`*.txt`）由 Shadowrocket 通过 RULE-SET URL 远程拉取，更新推送后刷新规则即可生效。
- `default.conf` 是完整配置模板：导入会覆盖本地手工规则，**导入前请先导出当前配置备份**。
- 当前机器上若使用本仓库规则集，只需把新增的 `RULE-SET,...,google-cloud-code.txt,PROXY` 一行加到「AI 与社媒规则」之前；或在配置编辑器中重新导入本仓库的 `default.conf`。

## 五、验证

- 在设备上访问 `https://daily-cloudcode-pa.googleapis.com/` 应能拿到 Google 的 404（说明域名走到了代理）。
- 查看 Shadowrocket 的连接日志，确认该域名命中的是 `google-cloud-code` / `ai-proxy` 规则集与 `PROXY` 组。
