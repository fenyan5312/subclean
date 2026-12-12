# 更新日志

## Xiao9clean v1.1.1 — 2026-12-12

- 修复 `scripts/install.ps1` 在 Windows PowerShell 5.1 下的解析失败（脚本改为纯 ASCII，避免无 BOM UTF-8 被按 ANSI 读取）。
- 启动改用 `start.cmd` 转发，带引号的路径与日志重定向在 cmd / PowerShell 下行为一致。
- 计划任务注册被系统拒绝时自动回退到启动文件夹快捷方式（实测：Access denied → 快捷方式写入成功）。

## Xiao9clean v1.1.0 — 2026-12-12

### 新增：安全与一致性（7 个独立开关，默认前六开启）

| 开关 | 参数 | 作用 |
|---|---|---|
| DNS 防泄露 | `dns` | DoH 端点全用 IP 字面量 + `respect-rules` + 独立 `proxy-server-nameserver` |
| fake-ip 防污染 | `fakeip` | fake-ip + NTP / 局域网 / 连通性探测排除表 |
| 禁用 IPv6 | `noipv6` | Clash `ipv6:false`；sing-box `dns.strategy=ipv4_only` |
| 流量嗅探 | `sniff` | Clash sniffer / sing-box `sniff` + `hijack-dns` |
| NTP 直连 | `ntp` | `DST-PORT,123 → DIRECT` + 时间域名绕开 fake-ip |
| TLS 指纹 | `fp` | 普通 TLS 节点补 `client-fingerprint: chrome` / uTLS |
| 出口锁定 | `ailock` | `profile.store-selected` / `cache_file.store_selected` |

### 新增：服务出口矩阵

- 21 个服务（AI / 社媒 / 即时通讯 / 电商），按「地区组（url-test）→ 服务组（select）→ 自动组（fallback）」三层生成。
- **默认启用全部服务**（`default_enabled` = 全量）；控制台首次加载即全选，`services` 参数缺省也是全部。
- 控制台服务出口面板按一级分类分选项卡（AI / 社媒 / 即时通讯 / 电商），分类内部仍按二级小类分组；切换选项卡不丢勾选与出口选择。
- 即时通讯独立为一级分类，Telegram / WhatsApp 归入其下。
- 只对拿到官方地区清单的服务做禁选：Claude / ChatGPT 排除 HK/MO/CN/RU/BY，Gemini 排除 CN/RU/BY；依据与核对日期见 `docs/region-policy.md`。
- 出口可覆盖：`egress.<服务>` = 地区码 / `auto` / `direct` / `off`；禁选地区会被后端兜底回退并告警。
- Clash、sing-box、Surge、Surfboard、QuantumultX、Loon 均已接入。

### 优化：策略组测速地址不再依赖 Google

- 生成的 url-test / fallback / load-balance 组默认改用 `https://cp.cloudflare.com/generate_204`：全球 anycast、国内可达、走 HTTPS，不再卡在 `www.gstatic.com`。
- 新增 `healthcheck` 参数：`google` 还原 ACL4SSR 原版 `http://www.gstatic.com/generate_204`，`cn` 用小米 204，`keep` 保留方案自带，也可直接填任意 http(s) 地址；控制台「进阶设置 → 测速地址」可填。

### 新增：本地部署与本地聚合导入

- 新增 `scripts/install.ps1` / `scripts/install.sh`：普通用户权限即可装好，默认只绑 `127.0.0.1:8080`，建数据目录、注册开机自启、启动并验证 `/api/health`。
- 新增 `INSTALL-AI.md`：把里面那段直接发给能执行命令的 AI，它会自己装好并回报验收输出。
- 本地来源支持：`127.0.0.1:25500/sub?token=x` 自动补 `http://`；`file:///C:/subs/list.txt` 或 `C:\subs\list.txt` 读本地文件；清单文件（一行一条订阅）自动展开合并；`url` 仍支持 `|` 多来源。
- 带空格的本地路径不再被空格拆分。

### 新增：环境自检

- CLI：`subclean doctor -config <文件> | -url <订阅> -expect <地区> -offline -json`。
- HTTP：`GET/POST /api/doctor`，控制台「安全与一致性 → 环境自检」直接调用。
- 配置侧检查 DNS / 嗅探 / IPv6 / NTP / 兜底规则；本机侧检查时区、SNTP 偏差、系统 DNS、全局 IPv6、出口 IP 与地区一致性；STUN 判断 WebRTC 是否绕过代理。

### 新增：可达性探测

- `POST /api/reach`：从本机或指定 HTTP(S)/SOCKS5 代理并发探测各平台入口，输出状态码与耗时。

### 其它

- `internal/region` 统一节点名 → 地区识别，`internal/clean` 改为复用它。
- sing-box 输出补齐服务分组与硬化块；无基础分组时补「🚀 节点选择」，避免未命中流量落到 `direct`。
- 版本号统一为 `Xiao9clean v1.0.0`；README 补品牌信息与宣传图。

## subclean v1.0.0 — 2026-12-11

首个版本：订阅聚合 / 清洗 / 转换，13 套 ACL4SSR 方案，9 种协议，6 类客户端输出，短链与自定义配置上传，内嵌控制台。
