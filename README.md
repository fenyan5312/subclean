# Xiao9clean · 订阅清洗台

**作者：筱玖** ｜ **官网：<https://www.xiao9.cc>**

![Xiao9clean · 订阅清洗台](docs/assets/promo.png)

> 可自部署的订阅聚合、清洗与转换服务。**一个 Go 二进制**，内嵌控制台与 3.5MB 规则数据，
> 不依赖数据库、不依赖 Node、不依赖外网规则源。

把任意来源的节点洗干净，吐成任何客户端能吃的配置：

```
多个订阅 / 节点链接 / Clash YAML / sing-box JSON
        │
        ├─ 解析 9 种协议：ss ssr vmess vless trojan hysteria2 tuic socks5 http
        ├─ 清洗：去脏 → 去重 → 包含 → 排除 → 重命名 → 地区 emoji → 名称唯一 → 自然排序
        ├─ 装配 13 套 ACL4SSR 方案（可自定义 INI）
        └─ 输出：Clash/Mihomo · sing-box · Surge · QuantumultX · Loon · Surfboard · 纯节点
```

---

## 1. 快速开始

```bash
# 需要 Go 1.22+
go build -o bin/subclean ./cmd/subclean

# 跑起来（数据目录默认 ./data）
./bin/subclean -addr :8080 -data ./data

# 打开控制台
# http://127.0.0.1:8080
```

零配置即可用：内置规则集全部随二进制打包，首次转换不需要访问 GitHub。

**验收自检**

```bash
go vet ./... && go test ./... -count=1   # 单元 + 接口 + 契约测试
node test/smoke.mjs                      # 真启动二进制 + 假订阅源 + 全矩阵冒烟
```

### 1.1 本地部署（127.0.0.1）

**一键安装**（不用管理员权限，默认只监听 `127.0.0.1:8080`，登录时自启）：

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

```bash
# Linux / macOS
bash ./scripts/install.sh
```

**发给 AI 装**：把 [`INSTALL-AI.md`](INSTALL-AI.md) 里那一段直接发给能执行命令的 AI，它会自己装好并回报验收结果。

**导入本地聚合的多种订阅**：`url` 支持本机地址与本地文件，多个用 `|` 或换行分隔。

| 写法 | 说明 |
|---|---|
| `127.0.0.1:25500/sub?token=x` | 本机订阅聚合器/转换器，不写 `http://` 也会自动补 |
| 多个本地地址 | 用竖线或换行分隔，合并成一份配置 |
| `file:///C:/subs/list.txt` / `C:\subs\list.txt` | 本地清单文件，一行一条订阅地址，自动展开合并 |

清单文件示例（`#` 开头为注释）：

```
# 我的本地订阅清单
http://127.0.0.1:25500/sub?token=airport-a
http://127.0.0.1:25500/sub?token=airport-b
https://example.com/api/v1/client/subscribe?token=c
```

命令行等价：`http://127.0.0.1:8080/sub?target=clash&url=file:///C:/subs/list.txt`

> 默认只绑回环地址。要跨设备导入，用 `-addr 0.0.0.0:8080` 显式放开，并在防火墙里只允许可信网段。

---

## 2. 功能

### 2.1 订阅来源
- 一行一个，换行 / 竖线 / 空格分隔，最多 64 个。
- 支持 http(s) 订阅地址与节点直链混填。
- 内容自动识别：base64 订阅、纯 URI 列表、Clash/Mihomo YAML、sing-box JSON。
- 单源失败不影响整体；全部失败才返回 502 并指出是哪个源、什么原因。

### 2.2 清洗（核心）
| 能力 | 参数 | 说明 |
|---|---|---|
| 包含 | `include` | 正则，命中任一保留；`香港\|日本` 或 `香港,日本` |
| 排除 | `exclude` | 正则，命中即丢；`剩余\|过期\|官网` |
| 重命名 | `rename` | `原名称@新名称`，反引号分隔多条，支持 `$1` 捕获 |
| 去重 | 默认 | 协议+地址+端口+凭据+传输全等视为同一节点 |
| 名称唯一 | 默认 | 同名追加 ` 2`、` 3`，避免客户端报重名 |
| 地区 emoji | `emoji` | 40+ 国家/城市关键词 → 国旗，已有旗帜不重复加 |
| 自然排序 | `sort` | `节点2` 排在 `节点10` 前 |
| 协议后缀 | `append_type` | 名称追加 `[SS]` 等 |

每次转换返回 `x-subclean-stats`：解析数、去重数、各阶段丢弃数、耗时。

### 2.3 13 套规则方案
在线标准 / 在线精简 / 在线全分组 / 在线全分组·增强去广告 / 在线全分组·多模式 /
在线标准·手动选择 / 内置全分组 / 内置标准 / 内置精简 / 内置精简·手动选择 /
内置精简·故障转移 / 内置精简·多模式 / 内置回国

- 方案实现为 ACL4SSR INI 语义（`ruleset=` + `custom_proxy_group=`），完全兼容现成 INI。
- 规则集三级来源：**内置快照 → 磁盘缓存（24h）→ 网络拉取**；网络失败自动降级并回
  `x-subclean-rule-cache: stale`，**断网也能出配置**。
- 大规则集（Clash > 2 万条 / sing-box > 5 千条）自动改用 `rule-providers` / `rule_set` 远程引用，
  避免配置膨胀到几 MB。
- `POST /api/config` 上传自定义 INI，得到长期地址后填进 `config=`。

### 2.4 输出格式
| target | 产物 |
|---|---|
| `clash` / `clashr` / `mihomo` / `clash-verge` / `stash` | YAML（proxies / proxy-groups / rules / rule-providers） |
| `singbox` / `sing-box` | JSON（1.11+：selector / urltest / route.rules / final） |
| `surge` / `surge4` / `surge5` | conf（含 `#!MANAGED-CONFIG` 自动更新头） |
| `quanx` / `quan` | conf（[server_local] / [policy] / [filter_local]） |
| `loon` | conf |
| `surfboard` | conf |
| `mixed` | base64 节点集（`list=true` 输出明文） |
| `v2ray` / `ss` / `ssr` / `trojan` | 单协议节点集 |

协议兼容性按客户端裁剪（例如 Surge 不支持 vless/tuic/ssr，会自动剔除并计入统计）；
全部被剔除时返回 422 并说明原因。

### 2.5 安全与一致性

控制台「安全与一致性」里 7 个独立开关，全部映射成 URL 参数；默认勾选前六项：

| 开关 | 参数 | 默认 | 作用 |
|---|---|---|---|
| DNS 防泄露 | `dns` | 开 | DoH 全 IP 字面量 + `respect-rules` + `proxy-server-nameserver` |
| fake-ip 防污染 | `fakeip` | 开 | fake-ip + NTP/局域网/连通性探测排除表 |
| 禁用 IPv6 | `noipv6` | 开 | Clash `ipv6:false`；sing-box `strategy:ipv4_only` |
| 流量嗅探 | `sniff` | 开 | TLS/HTTP/QUIC + `parse-pure-ip` |
| NTP 直连 | `ntp` | 开 | `UDP 123 → DIRECT` + 时间域名绕开 fake-ip |
| TLS 指纹 | `fp` | 开 | 普通 TLS 节点补 `client-fingerprint: chrome` |
| 出口锁定 | `ailock` | 关 | `profile.store-selected`，手选出口重启不丢 |

> NTP 走代理会引入时钟漂移，而 VMess/TLS 握手对时间敏感——这是最容易被忽略的“看起来能连但不稳定”根因。

### 2.6 服务出口矩阵

按服务独立选出口，**默认启用全部 21 个服务**（`/api/services` 的 `default_enabled` 即全量）。
控制台按一级分类分选项卡：**AI / 社媒 / 即时通讯 / 电商**，分类内部再按二级小类分组；切换选项卡不丢勾选与出口选择。

| 分类 | 服务 | 地区约束 |
|---|---|---|
| AI | 🤖 Claude | 只允许 Anthropic 支持地区（可在 `egress.claude` 覆盖） |
| AI | 💬 ChatGPT | 排除 HK/MO/CN/RU/BY（台湾可用） |
| AI | ✨ Gemini | 排除 CN/RU/BY（港澳台可用） |
| AI | 🔎 Perplexity · 🧑‍💻 GitHub Copilot | 不禁选 |
| 社媒 | 🎵 TikTok · 📷 Instagram · 🐦 X · 📘 Facebook · 👽 Reddit | 不禁选 |
| 即时通讯 | 📲 Telegram · 🟢 WhatsApp | 不禁选 |
| 电商 | 📦 Amazon · 🏷️ eBay · 🛒 AliExpress · 🧺 Temu · 🇷🇺 Ozon · 🧡 Shopee · 🛍️ TikTok Shop · 🛍 Shopify · 💳 PayPal | 不禁选 |

每个服务生成三层结构：

```
🤖 Claude        select  →  🇺🇸 美国 / 🇯🇵 日本 / 🇸🇬 新加坡 / 🤖 Claude 自动 / DIRECT
🇺🇸 美国         url-test → 只含美国节点（同地区内自动切，不跨区）
🤖 Claude 自动   fallback → 美国 → 日本 → 新加坡（当前地区全挂才降级）
```

参数：`services=claude,chatgpt,x`（`off` 表示全关，缺省 = 全部）、`egress.claude=jp`（指定地区）、`egress.x=direct`（直连）、`egress.gemini=auto`（优先级自动）。

地区识别靠节点名关键词；识别不出的节点进不了 AI 组（strict 行为），避免把香港节点当美国用。

### 2.7 环境自检与可达性测试

**多内核 doctor**：`subclean doctor` / `GET,POST /api/doctor` 自动识别 Clash YAML、sing-box JSON、Surge、Surfboard、QuantumultX、Loon 六类配置，分别校验 DNS 防泄露、流量嗅探、IPv6、NTP 直连与兜底规则。

**本机侧检查**：时区、SNTP 时钟偏差（>3s 判失败）、系统 DNS、全局 IPv6、出口 IP 与国家一致性。

**WebRTC 泄露**：用 STUN 探测 UDP 出口，与代理出口 IP 不一致即判失败；`-offline` / `offline=1` 可跳过联网项。

**可达性测试**：`POST /api/reach` 从本机或指定 HTTP(S)/SOCKS5 代理并发探测 21 个平台入口，返回状态码与耗时；SOCKS5 把域名交给代理解析，不泄露本地 DNS。

---

## 3. HTTP 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| GET | `/` | 内嵌控制台 |
| GET | `/api/health` | `{"ok":true,"engine":{...}}` |
| GET | `/sub?…` | 订阅入口（兼容 subconverter 参数） |
| POST | `/api/convert` | 同上，参数走 JSON |
| POST | `/api/shorten` | `{"url"}` → `201 {"id","url"}` |
| GET | `/s/{id}` | 302 跳到原始订阅 |
| POST | `/api/config` | `{"content"}` 上传 INI → `201 {"id","url"}` |
| GET | `/configs/{id}.ini` | 取回上传的 INI |
| GET | `/api/presets` / `/api/targets` | 方案 / 格式元数据 |
| GET | `/rules/source?src=` | 规则集转 sing-box source JSON |
| GET | `/api/services` | 服务清单、可选地区、默认启用集 |
| GET/POST | `/api/doctor` | 配置 + 本机自检 |
| POST | `/api/reach` | 从本机或指定代理探测各平台可达性 |

### 参数（`/sub` 与 `/api/convert` 通用）

| 参数 | 说明 |
|---|---|
| `target` | **必填**，见上表 |
| `url` | 来源，`\|` 或换行分隔 |
| `config` | `config/xxx.ini` / `https://…` / 空（默认内置精简） |
| `include` `exclude` `rename` | 清洗规则 |
| `emoji` `udp` `tfo` `sort` `append_type` `scv` `fdn` `expand` `list` `insert` `new_name` | 开关 |
| `dns` `fakeip` `noipv6` `sniff` `ntp` `fp` `ailock` | 安全与一致性开关（`1`/`0`，默认见 2.5） |
| `services` | 启用的服务，逗号分隔；`off` 全关 |
| `egress.<服务>` | `us` / `jp` / … / `auto` / `direct` / `off` |
| `filename` | 下载文件名 |
| `ver` | 客户端版本（surge=4/5） |
| `healthcheck` | 策略组测速地址。缺省 `https://cp.cloudflare.com/generate_204`（不依赖 Google）；`google` 还原 ACL4SSR 的 `http://www.gstatic.com/generate_204`；`cn` 用小米 204；`keep` 保留方案自带；也可直接填 http(s) 地址 |

### 错误语义

| 码 | 场景 |
|---|---|
| 400 | 未填来源 / 来源超 64 / 来源协议非法 / 未知 target / config 非法 / 上传超 512KB |
| 422 | 清洗后无可用节点（筛选太严或协议不兼容） |
| 502 | 所有来源拉取失败 |
| 500 | 渲染失败（附阶段） |

响应体统一 `{"error":"…"}`。

---

## 4. 命令行

```
subclean -addr :8080 -data ./data
subclean -version

# 环境自检（配置 + 本机时区/NTP/DNS/IPv6/出口）
subclean doctor -config config.yaml -expect us
subclean doctor -url "http://127.0.0.1:8080/sub?target=clash&url=..." -expect jp
subclean doctor -offline          # 跳过联网检查
subclean doctor -json             # 机器可读输出
```

环境变量：`SUBCLEAN_ADDR`、`SUBCLEAN_DATA`。

反向代理记得透传 Host：`proxy_set_header Host $host;`（短链与配置地址依赖它生成绝对路径）。

### 配置校验工具

```bash
cat config.yaml | go run ./tools/configcheck -kind clash -nodes 9
go run ./tools/configcheck -kind singbox -f config.json
```

---

## 5. 目录结构

```
cmd/subclean/          入口
internal/model/        Node 模型 + 9 种协议 URI 还原
internal/parse/        URI / base64 / Clash YAML / sing-box JSON 解析
internal/fetch/        并发拉取（超时、体积上限、错误简化）
internal/clean/        清洗管线 + emoji 表
internal/region/       节点名 → 国家/地区识别
internal/policy/       服务出口矩阵（服务 → 地区组 → 规则）
internal/doctor/       配置 + 本机一致性自检（含 SNTP 客户端）
internal/reach/        本机/代理 → 平台可达性探测（HTTP + SOCKS5）
internal/rules/        INI 解析、13 套方案、规则集缓存与降级、embed 数据
internal/emit/         clash / singbox / surge / quanx / loon / plain 渲染
internal/store/        短链与上传配置（原子写）
internal/api/          路由、参数校验、编排
web/                   控制台（原生 JS，go:embed 内嵌）
tools/configcheck/     配置结构校验器
test/smoke.mjs         端到端冒烟（真进程 + 假订阅源 + 全矩阵）
```

---

## 6. 与 subconverter 的差异

| 维度 | subconverter | SubClean |
|---|---|---|
| 实现 | C++ | Go 单二进制（约 15MB，含规则） |
| 规则 | INI + 文件系统 | INI 兼容 + embed 快照 + 缓存 + stale 语义 |
| 清洗 | include/exclude/rename | + 去重、有效性、名称唯一、地区 emoji、自然排序、逐项统计 |
| 错误 | 单句 error | 状态码分级 + 具体源/阶段 + `x-subclean-*` 头 |
| 大规则集 | 全量内联 | 超阈值自动远程引用 |
| 二次开发 | 改 C++ | 全部能力是可 `import` 的 Go 包 |

---

## 7. 授权与数据来源

- **代码**：MIT，见 [LICENSE](LICENSE)。
- **内置规则方案与规则集**：来自 [ACL4SSR](https://github.com/ACL4SSR/ACL4SSR)，以快照形式内置以便离线使用；
  规则内容版权归上游，商用前请自行确认其授权条款。规则数据与代码的授权相互独立。
- 本仓库未包含 subconverter 源码。

---

## 8. 已知边界

- 不做节点测速/探活，不做计费与用户体系，不做订阅分发鉴权（交给反向代理）。
- sing-box 不支持 SSR，Surge 不支持 vless/hysteria2/tuic 等，均按能力矩阵剔除。
- 单进程文件存储；多实例部署时各自独立（共享存储需自行替换 `internal/store`）。

---

## 9. 联系

- 作者：筱玖
- 官网：<https://www.xiao9.cc>
- QQ：88574102
