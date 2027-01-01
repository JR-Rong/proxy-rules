# 生成 Shadowrocket / Mihomo 配置

`scripts/generate_proxy_configs.py` 读取两批节点分享链接，按本仓库规则生成可一键导入的配置。脚本只用 Python 3 标准库，macOS / Linux 可直接运行。

**不要把真实分享链接、生成结果或 realm 配置提交进 git。** 默认输出目录 `output/` 已加入 `.gitignore`。

## 三种节点模式

生成结果里会同时包含：

1. **直连韩国**：Batch 1 的韩国入口节点
2. **韩国中转美国**：美国节点经韩国中转后的出口
3. **直连美国**：Batch 2 的美国节点

主策略组 `PROXY` 可在这三种模式之间切换。`Google-Cloud-Code` 与 `AI` 默认走 **韩国中转美国**，便于 Antigravity / Cloud Code 使用稳定出口。

## 输入

- **Batch 1（中转 / 韩国入口）**：韩国节点分享链接，每行一条。空行和 `#` 注释会被忽略。
- **Batch 2（直连 / 美国节点）**：美国节点分享链接，每行一条。

支持的协议：`vmess://`、`vless://`（含 Reality / TLS / WS / gRPC / xhttp / flow）、`hysteria2://`、`hy2://`、`tuic://`、`anytls://`、`trojan://`、`ss://`。

### 交互式两步粘贴

```bash
python3 scripts/generate_proxy_configs.py --interactive
```

按提示先粘贴 Batch 1，空行结束；再粘贴 Batch 2，空行结束。

### 文件 / 命令行

`--relay-file` 与 `--kr-file` 等价，`--direct-file` 与 `--us-file` 等价：

```bash
python3 scripts/generate_proxy_configs.py \
  --kr-file /path/to/korea-links.txt \
  --us-file /path/to/us-links.txt
```

```bash
python3 scripts/generate_proxy_configs.py \
  --relay-file /path/to/korea-links.txt \
  --direct-file /path/to/us-links.txt \
  --output-dir output
```

## 两种中转方式

### 默认：客户端链式中转（`--relay-mode chain`）

韩国机器上**不用**再装中转服务。

- Mihomo：美国节点保留原 UUID / 密码 / TLS / Reality / SNI，并设置 `dialer-proxy: 韩国中转入口`
- Shadowrocket：在生成的 `shadowrocket.conf` 里用 `[Proxy Group]` 的 `relay` 链，顺序是先韩国入口、再美国落地

如果美国节点是 `hy2` / Hysteria2 或 `tuic`（UDP/QUIC），韩国入口也必须支持 UDP 转发。链式中转对 hy2 / TUIC / Reality 可能不如端口转发稳定。命令行会打印这类警告。

### 服务器端口转发（`--relay-mode realm`）

这种模式**需要在韩国机器上单独配置并运行 realm**。生成脚本只写出配置，不会登录或改动韩国服务器。

```bash
python3 scripts/generate_proxy_configs.py \
  --kr-file /path/to/korea-links.txt \
  --us-file /path/to/us-links.txt \
  --relay-mode realm \
  --realm-host <韩国机器的IP或域名> \
  --realm-port-start 10086
```

脚本会：

- 把每个美国节点映射到韩国主机的一个监听端口（从 `10086` 递增）
- 生成的客户端节点改为连接 `韩国主机:分配端口`，同时保留原 UUID / 密码 / SNI / TLS / Reality 参数
- 额外写出 `output/realm-config.toml`

把 `realm-config.toml` 拷到韩国机器后：

```bash
# 在韩国机器上安装 realm 后执行
realm -c realm-config.toml
```

并在韩国机器防火墙 / 安全组放行对应监听端口。`config.toml` 已设置 `no_tcp = false`、`use_udp = true`，因此 hy2、TUIC 等 UDP 协议也可以走这层转发。

## 生成文件

默认写到 `output/`：

| 文件 | 用途 |
| --- | --- |
| `mihomo.yaml` | Mihomo / Clash Meta 完整配置，可直接导入 |
| `shadowrocket.conf` | 基于本仓库 `shadowrocket/default.conf`，并加入三种模式的策略组 |
| `shadowrocket-links.txt` | 带 `[直连韩国]` / `[直连美国]` / `[韩国中转美国]` 前缀的分享链接 |
| `shadowrocket-subscription.txt` | 上述链接的 Base64 订阅，可供 Shadowrocket 一键导入 |
| `realm-config.toml` | 仅 `--relay-mode realm` 时生成，放到韩国机器上运行 |

`mihomo.yaml` 通过 HTTP rule-provider 引用本仓库 `mihomo/rules/*.yaml`，其中 `google-cloud-code` 位于 `ai-proxy` 之前。配置关闭 IPv6，并用 `AND,((NETWORK,UDP),(DST-PORT,443)),REJECT` 禁用 QUIC / UDP 443。

## 一键导入

### Mihomo / Clash Meta

1. 打开客户端的配置 / 配置文件页面。
2. 导入 `output/mihomo.yaml`。
3. 在 `PROXY` 中选择 `直连韩国`、`韩国中转美国` 或 `直连美国`。
4. 如需固定 Cloud Code 出口，保持 `Google-Cloud-Code` 为 `韩国中转美国`。

### Shadowrocket

1. 先导入节点：复制 `shadowrocket-subscription.txt` 的内容作为订阅，或逐条导入 `shadowrocket-links.txt`。
2. 再导入 `shadowrocket.conf`（导入前请先导出当前配置备份）。
3. 在首页选择 `PROXY`，再切换三种模式。
4. **chain 模式**必须导入 `shadowrocket.conf`。Shadowrocket 的分享链接本身不携带链式中转参数，链式关系写在配置的 `[Proxy Group]` `relay` 行里，顺序为 `relay, 韩国中转入口, 美国节点`。
5. **realm 模式**下，`[韩国中转美国]` 分享链接已经指向韩国监听端口，导入订阅即可使用；仍建议同时导入 `.conf` 以带上规则和策略组。

## 测试

```bash
python3 -m unittest tests.test_generate_proxy_configs -v
```
