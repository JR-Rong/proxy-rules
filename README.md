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
```

## 一、关于「fallback」的两个概念

- **全局路由（Global Routing）**：只有「配置 / 代理 / 直连」三档，用来决定**是否**走代理，不是 fallback。
- **Fallback（故障转移）**：是**策略组（Proxy Group）**的类型，在「代理分组」里把多个节点编成一个组，按顺序健康检查，前一个不可用时自动切到下一个。它决定**走哪个节点**。

因此要稳定 Google API，需要两步：

1. 规则层：把 Google 相关域名交给同一个策略组（本仓库的 `google-cloud-code.txt` + `ai-proxy.txt`）。
2. 策略层：把该策略组（默认名 `PROXY`）改成 **Fallback** 类型，而不是 `url-test` / 轮询，并把 2~3 个稳定节点按优先级排好。

### 在 Shadowrocket 里设置 Fallback 组

1. 打开 Shadowrocket →「代理」→ 找到名为 `PROXY` 的分组（或新建一个分组）。
2. 类型选择 **Fallback**（故障转移）；注意不要选 url-test，url-test 会按延迟切换，切换瞬间可能中断正在进行的 TLS 流。
3. 按优先级加入节点：第一个是最稳定的专线/独享 IP，其后是备用。组内节点越少、越稳定，抖动越小。
4. 「全局路由」保持 **配置** 即可（无需改成代理）。

## 二、本次变更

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
