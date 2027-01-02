# 生成 Shadowrocket / Mihomo 配置

`scripts/generate_proxy_configs.py` 读取香港、首尔、美国三批节点分享链接，按本仓库规则生成可一键导入的配置。脚本只用 Python 3 标准库，macOS / Linux 可直接运行。

**不要把真实分享链接、生成结果或 realm 配置提交进 git。** 默认输出目录 `output/` 已加入 `.gitignore`。

## 五种节点模式

当香港、首尔、美国三批都提供时，生成结果会同时包含：

1. **香港直连**：香港节点
2. **首尔直连**：首尔节点
3. **香港中转美国**：美国节点经香港中转后的出口
4. **首尔中转美国**：美国节点经首尔中转后的出口
5. **直连美国**：美国节点

香港或首尔可以只提供其中一批；缺哪一批，对应的直连 / 中转模式就不会生成。美国节点用于中转模式和直连美国。若只提供香港或首尔、不提供美国，则只生成对应直连模式。

主策略组 `PROXY` 可在已生成的模式之间切换。`Google-Cloud-Code` 与 `AI` 默认优先走 **香港中转美国**，其次 **首尔中转美国**、**直连美国**、**首尔直连**。这两组不会默认落到 **香港直连**，因为香港出口 IP 常被 OpenAI / Claude / Gemini 限制。

## 输入

- **香港节点**：每行一条分享链接。空行和 `#` 注释会被忽略。可留空。
- **首尔节点**：每行一条分享链接。可留空。`--kr-file` / `--seoul-file` / `--relay-file` 都指向这一批。
- **美国节点**：每行一条分享链接。`--us-file` 与 `--direct-file` 等价。

支持的协议：`vmess://`、`vless://`（含 Reality / TLS / WS / gRPC / xhttp / flow）、`hysteria2://`、`hy2://`、`tuic://`、`anytls://`、`trojan://`、`ss://`。

`hysteria2://` / `hy2://` 链接里的 `pinSHA256`（大小写不敏感）会写入 Mihomo 的 `fingerprint`，并原样保留在 Shadowrocket 分享链接中。

### 交互式三步粘贴

```bash
python3 scripts/generate_proxy_configs.py --interactive
```

按提示依次粘贴：

1. 香港节点（没有可直接回车跳过）
2. 首尔节点（没有可直接回车跳过）
3. 美国节点（若只使用香港 / 首尔直连，也可回车跳过）

### 文件 / 命令行

```bash
python3 scripts/generate_proxy_configs.py \
  --hk-file /path/to/hk-links.txt \
  --seoul-file /path/to/seoul-links.txt \
  --us-file /path/to/us-links.txt
```

旧参数仍然可用：`--kr-file` / `--relay-file` 表示首尔节点，`--direct-file` 表示美国节点。

```bash
python3 scripts/generate_proxy_configs.py \
  --kr-file /path/to/seoul-links.txt \
  --us-file /path/to/us-links.txt \
  --output-dir output
```

## 两种中转方式

### 默认：客户端链式中转（`--relay-mode chain`）

香港 / 首尔机器上**不用**再装中转服务。

- Mihomo：`[香港中转美国]` 节点设置 `dialer-proxy: 香港中转入口`；`[首尔中转美国]` 节点设置 `dialer-proxy: 首尔中转入口`
- Shadowrocket：在生成的 `shadowrocket.conf` 里用 `[Proxy Group]` 的 `relay` 链，顺序是先对应地区入口、再美国落地

如果美国节点是 `hy2` / Hysteria2 或 `tuic`（UDP/QUIC），对应中转入口也必须支持 UDP 转发。链式中转对 hy2 / TUIC / Reality 可能不如端口转发稳定。命令行会打印这类警告。

### 服务器端口转发（`--relay-mode realm`）

这种模式**需要在香港和/或首尔机器上单独配置并运行 realm**。生成脚本只写出配置，不会登录或改动这些服务器。

```bash
python3 scripts/generate_proxy_configs.py \
  --hk-file /path/to/hk-links.txt \
  --seoul-file /path/to/seoul-links.txt \
  --us-file /path/to/us-links.txt \
  --relay-mode realm \
  --hk-realm-host <香港机器的IP或域名> \
  --hk-realm-port-start 10086 \
  --kr-realm-host <首尔机器的IP或域名> \
  --kr-realm-port-start 10086
```

`--realm-host` / `--seoul-realm-host` 与 `--kr-realm-host` 等价；`--realm-port-start` / `--seoul-realm-port-start` 与 `--kr-realm-port-start` 等价。

脚本会：

- 把每个美国节点分别映射到香港、首尔主机的监听端口（默认都从 `10086` 递增）
- 生成的客户端节点改为连接 `中转主机:分配端口`，同时保留原 UUID / 密码 / SNI / TLS / Reality / pinSHA256 参数
- 同时使用香港和首尔时，写出 `output/realm-hk-config.toml` 与 `output/realm-seoul-config.toml`
- 只使用其中一个中转地区时，写出 `output/realm-config.toml`

把对应 TOML 拷到香港或首尔机器后：

```bash
# 在对应中转机器上安装 realm 后执行
realm -c realm-hk-config.toml
# 或
realm -c realm-seoul-config.toml
```

并在该机器防火墙 / 安全组放行对应监听端口。配置已设置 `no_tcp = false`、`use_udp = true`，因此 hy2、TUIC 等 UDP 协议也可以走这层转发。

## 生成文件

默认写到 `output/`：

| 文件 | 用途 |
| --- | --- |
| `mihomo.yaml` | Mihomo / Clash Meta 完整配置，可直接导入 |
| `shadowrocket.conf` | 基于本仓库 `shadowrocket/default.conf`，并加入五种模式的策略组 |
| `shadowrocket-links.txt` | 带 `[香港直连]` / `[首尔直连]` / `[香港中转美国]` / `[首尔中转美国]` / `[直连美国]` 前缀的分享链接 |
| `shadowrocket-subscription.txt` | 上述链接的 Base64 订阅，可供 Shadowrocket 一键导入 |
| `realm-config.toml` | 仅一个中转地区的 `--relay-mode realm` 时生成 |
| `realm-hk-config.toml` / `realm-seoul-config.toml` | 同时使用香港和首尔 realm 中转时生成 |

`mihomo.yaml` 通过 HTTP rule-provider 引用本仓库 `mihomo/rules/*.yaml`，其中 `google-cloud-code` 位于 `ai-proxy` 之前。配置关闭 IPv6，并用 `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` 禁用 QUIC / UDP 443。

## 一键导入

### Mihomo / Clash Meta

1. 打开客户端的配置 / 配置文件页面。
2. 导入 `output/mihomo.yaml`。
3. 在 `PROXY` 中选择五种模式之一。
4. 如需固定 Cloud Code 出口，保持 `Google-Cloud-Code` 为 `香港中转美国` 或 `首尔中转美国`。

### Shadowrocket

1. 先导入节点：复制 `shadowrocket-subscription.txt` 的内容作为订阅，或逐条导入 `shadowrocket-links.txt`。
2. 再导入 `shadowrocket.conf`（导入前请先导出当前配置备份）。
3. 在首页选择 `PROXY`，再切换五种模式。
4. **chain 模式**必须导入 `shadowrocket.conf`。Shadowrocket 的分享链接本身不携带链式中转参数，链式关系写在配置的 `[Proxy Group]` `relay` 行里，顺序为 `relay, 香港中转入口或首尔中转入口, 美国节点`。
5. **realm 模式**下，`[香港中转美国]` / `[首尔中转美国]` 分享链接已经指向对应中转监听端口，导入订阅即可使用；仍建议同时导入 `.conf` 以带上规则和策略组。

## 测试

```bash
python3 -m unittest tests.test_generate_proxy_configs -v
```
