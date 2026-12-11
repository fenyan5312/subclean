# 订阅清洗台 · 产品需求文档（PRD）

| 项 | 内容 |
|---|---|
| 产品名 | 订阅清洗台（SubClean） |
| 版本 | v1.1 |
| 文档日期 | 2026-12-12 |
| 状态 | 已冻结（与 TDD v1.1 配套） |
| 参考产品 | 订阅工坊 `https://sub.stjhub.com/`（前端自研 + subconverter v0.9.1 后端） |
| 技术形态 | Go 1.22+ 单二进制，前端内嵌，零外部运行时依赖 |

---

## 1. 背景与问题

### 1.1 谁在用
- **自建用户**：自己有几条机场订阅 + 自建节点，希望合成一份干净配置。
- **小圈子维护者**：给家人/朋友发一条订阅链接，需要把脏节点、广告、重复节点挡在外面。
- **折腾型用户**：想按自己的规则改分流，不想动 C++ 的 subconverter 源码。

### 1.2 现在有什么不好
| 痛点 | 现状 |
|---|---|
| 二进制部署难 | subconverter 是 C++，交叉编译、依赖、体积都麻烦 |
| 规则体系封闭 | INI + 内置 rules 目录，定制要改文件系统，无法编程化 |
| 清洗能力弱 | 只有 include/exclude/rename，去重、有效性、排序、地区标记都靠客户端 |
| 无二次开发接口 | 想接自己的节点池/审计/计量，没有干净的 Go 包 |
| 可观测性差 | 转换失败只给一句 `error`，不说哪个源挂了、哪个节点被丢、为什么 |

### 1.3 本产品要解决
用**一个 Go 二进制**提供「订阅聚合 → 协议解析 → 清洗 → 规则装配 → 多客户端配置输出」的完整链路，
同时保留 subconverter 生态里已经被用户熟悉的 URL/参数约定（`/sub?target=&url=&config=`），
让老客户端链接**改个域名就能用**。

---

## 2. 产品定位

> **一句话**：可自部署的订阅清洗与转换服务，把任意来源的节点洗干净，吐成任何客户端能吃的配置。

**设计原则**
1. **能跑通优先**：一条 `subclean -addr :8080` 就能用，不依赖数据库、不依赖 Node、不依赖外网规则源。
2. **失败要说清楚**：每个错误都必须指出「哪个环节、哪个源、什么原因」，禁止一句 `转换失败`。
3. **清洗是第一等功能**：不是转换的附庸。节点去重、改名、地区标记、有效性剔除都要有独立统计。
4. **契约向后兼容**：参考产品的 `/sub` 参数语义保持一致；新增能力只做加法。

**非目标（v1 不做）**
- 不做机场计费/套餐/用户体系。
- 不做服务端节点测速与可用性探活（不在转换链路里发探测请求）。
- 不做订阅分发鉴权（token/防盗链），部署方自行用反代解决。
- 不做二维码生成（v1 只给复制链接 + 一键导入 deep link）。
- 不自研 TUN/内核，不替代 mihomo / sing-box。

---

## 3. 用户与场景

### 3.1 角色
| 角色 | 目标 | 关键动作 |
|---|---|---|
| 自建用户 | 三个机场合成一份 | 粘贴多源 → 排除「剩余/过期」→ 选 Full 方案 → 复制链接 |
| 圈子维护者 | 发一条稳定短链 | 生成订阅 → 存短链 → 发群里 → 客户端一键导入 |
| 规则折腾者 | 用自己写的 INI | 上传 INI → 拿 `configs/<id>.ini` → 填进 `config=` |

### 3.2 核心用户旅程
```
① 添加订阅（URL / 节点链接 / 文件 / 示例）
        ↓
② 选客户端格式（Clash / sing-box / Surge / QuantumultX / 纯节点）
        ↓
③ 选规则方案（13 套内置/在线 + 自定义 INI）
        ↓
④ 进阶清洗（包含 / 排除 / 重命名 / 去重 / 排序 / emoji）
        ↓
⑤ 生成链接 → 预览转换（服务端真跑）→ 复制 / 短链 / 一键导入
        ↓
⑥ 客户端订阅该链接，后续每次拉取都按同样规则实时清洗
```

---

## 4. 功能需求

### 4.1 订阅来源（P0）

| ID | 需求 | 验收 |
|---|---|---|
| F-1.1 | 支持一行一个来源，换行、`\|`、空格分隔 | `a\nb`、`a\|b` 均解析为 2 个源 |
| F-1.2 | 来源可为 http(s) 订阅地址 | 拉取→解码→解析成功 |
| F-1.3 | 来源可为节点 URI 直链 | `ss://…` `vmess://…` 等直接入池 |
| F-1.4 | 单次最多 64 个来源 | 第 65 个 → 400 明确报错 |
| F-1.5 | 支持上传本地文件（txt / yaml / json） | 前端读文件填入来源框 |
| F-1.6 | 任意单源失败不拖垮整体 | 其余源正常输出，响应头/统计里标记失败源 |
| F-1.7 | 单源超时 20s、总超时 60s、单源上限 8MB | 超限给出明确错误 |

**内容格式自动识别**（同一份内容按以下顺序尝试）：
1. Base64（标准/URL-safe，带或不带 padding）→ 解出文本再判
2. Clash / Mihomo YAML（含 `proxies:`）
3. sing-box JSON（含 `outbounds`）
4. 纯文本 URI 列表（每行一个）

### 4.2 协议支持（P0）

| 协议 | 解析 | Clash | sing-box | Surge | QX | Loon | URI 还原 |
|---|---|---|---|---|---|---|---|
| ss (SIP002) | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| ssr | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| vmess | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| vless（含 REALITY） | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ |
| trojan | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| hysteria2 / hy2 | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ |
| tuic (v5) | ✅ | ✅ | ✅ | ❌ | ❌ | ❌ | ✅ |
| socks5 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |
| http(s) 代理 | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ | ✅ |

> 某客户端不支持的协议在该 target 下被剔除，并计入 `dropped_unsupported` 统计；
> 全部被剔除时返回 **422** 且说明原因。

### 4.3 清洗能力（P0，本产品核心）

| ID | 能力 | 规则 | 验收 |
|---|---|---|---|
| F-3.1 | 包含过滤 | 逗号/`\|` 分隔多条正则，命中任一保留（匹配节点名） | `香港\|日本` 只留含这些词的节点 |
| F-3.2 | 排除过滤 | 同上，命中即丢 | `剩余\|过期\|官网` 全被剔除 |
| F-3.3 | 重命名 | `原名称@新名称`，多条用反引号或换行分隔；原名称按正则解释，支持 `$1` 捕获 | `(?i)hk@🇭🇰 香港` 生效 |
| F-3.4 | 去重 | `type+server+port+认证+传输` 全等视为重复，保留首个 | 3 个相同 ss 只留 1 个 |
| F-3.5 | 名称去重 | 同名节点追加 ` 2`、` 3`，保证 mihomo 不报名称冲突 | 输出内名称唯一 |
| F-3.6 | 有效性剔除 | 空 host、端口不在 1-65535、缺必需凭据、未知协议 → 丢弃 | 计数可见 |
| F-3.7 | 地区 emoji | 按名称关键词补国旗（港台新日美韩英德俄…）；已有 emoji 不重复加 | `HK-01` → `🇭🇰 HK-01` |
| F-3.8 | 排序 | 名称自然序（数字按数值） | `节点2` 在 `节点10` 前 |
| F-3.9 | 清洗统计 | 返回 `total/kept/dropped_*/deduped/renamed` | 响应头 `x-subclean-stats` 可见 |

### 4.4 规则方案（P0）

| ID | 需求 |
|---|---|
| F-4.1 | 内置 13 套方案，名称/语义与参考产品对齐：在线标准、在线精简、在线全分组、在线全分组·增强去广告、在线全分组·多模式、在线标准·手动选择、内置全分组、内置标准、内置精简、内置精简·手动选择、内置精简·故障转移、内置精简·多模式、内置回国 |
| F-4.2 | 方案以 ACL4SSR INI 语义表达，`config=config/xxx.ini` 取内置，`config=https://…` 取远程 |
| F-4.3 | INI 解析支持：`ruleset=`、`custom_proxy_group=`、`enable_rule_generator`、`overwrite_original_rules` |
| F-4.4 | 规则集来源：内置 `.list`（离线优先）；远程 URL；拉取失败时用最近成功缓存，并回 `x-subclean-rule-cache: stale` |
| F-4.5 | 规则集缓存 24h，落盘 `data/cache/rules/` |
| F-4.6 | 代理组类型支持 `select` / `url-test` / `fallback` / `load-balance` / `relay` |
| F-4.7 | 大规则集在输出侧自动转远程引用：Clash > 20000 条用 `rule-providers`，sing-box > 5000 条用 `rule_set`（避免配置膨胀到 MB 级） |
| F-4.8 | 自定义 INI 上传 → `POST /api/config` → 返回可长期引用的 `configs/<id>.ini` |

### 4.5 输出格式（P0）

| target | 产物 | 关键点 |
|---|---|---|
| `clash` / `clashr` / `mihomo` | YAML | proxies / proxy-groups / rules / rule-providers；名称唯一且带 emoji |
| `singbox` | JSON | 1.11+ schema：outbounds(selector/urltest) + route.rules + final |
| `surge` (4/5) | conf | `#!MANAGED-CONFIG` 头、[Proxy]/[Proxy Group]/[Rule] |
| `quanx` / `quan` | conf | [server_local]/[policy]/[filter_local] |
| `loon` | conf | [Proxy]/[Proxy Group]/[Rule] |
| `surfboard` | conf | Surge 兼容子集 |
| `mixed` | base64 文本 | 全协议原样透传，`list=true` 时输出明文 |
| `v2ray` / `vmess` | base64 | 仅 vmess/vless |
| `ss` / `ssr` / `trojan` | base64 | 单协议过滤 |

**通用选项**：`emoji`、`udp`、`tfo`、`sort`、`append_type`（名称追加协议）、`scv`（跳过证书校验）、`fdn`（过滤非法节点）、`expand`、`list`、`insert`、`new_name`、`filename`、`ver`。

### 4.6 在线订阅链接与短链（P0）

| ID | 需求 |
|---|---|
| F-6.1 | 生成 `/sub?target=…&url=…&config=…` 链接（前端本地拼，不发起请求） |
| F-6.2 | 「预览转换」= 真调服务端，把结果渲染在页面（文本/JSON 高亮） |
| F-6.3 | 短链：`POST /api/shorten {url}` → `201 {"id","url"}`，`GET /s/<id>` 302 跳转 |
| F-6.4 | 短链落盘持久化，重启不丢 |
| F-6.5 | 一键导入 deep link：`clash-verge://install-config?url=`、`stash://install-config?url=`、`shadowrocket://add/` |
| F-6.6 | 复制失败时降级提示手动复制（兼容非安全上下文） |

### 4.7 Web 控制台（P1）

- 单页，无构建步骤，Go `embed` 内嵌。
- 三段式布局：来源 → 格式/方案 → 进阶 → 结果。
- 深色/浅色跟随系统；移动端可用。
- 客户端与方案均支持关键词搜索（含英文/拼音式关键词）。
- 结果区支持：预览文本、字节数、复制链接、复制短链、一键导入。

### 4.8 可观测（P1）

| ID | 需求 |
|---|---|
| F-8.1 | `GET /api/health` → `{"ok":true,"engine":{"ok":true,"version":"Xiao9clean v1.1.0"}}` |
| F-8.2 | 每次转换返回 `x-subclean-stats`：源数、节点数、各阶段丢弃数、耗时 |
| F-8.3 | 结构化日志：`ts level event target sources kept dropped ms` |
| F-8.4 | `x-subclean-rule-cache: stale` 表示规则走了降级缓存 |


### 4.9 安全与一致性（P0，v1.1）

| ID | 需求 | 验收 |
|---|---|---|
| F-9.1 | DNS 防泄露：DoH 端点必须为 IP 字面量；启用 `respect-rules`；单独的 `proxy-server-nameserver` | 断网也能看配置，四项齐全 |
| F-9.2 | fake-ip 排除表覆盖 NTP、局域网、连通性探测域名 | 时间域名不在 fake-ip 范围内 |
| F-9.3 | 禁用 IPv6（Clash `ipv6:false` / sing-box `ipv4_only`） | 输出中存在对应字段 |
| F-9.4 | 流量嗅探 TLS/HTTP/QUIC + `parse-pure-ip` + `override-destination:false` | 输出中存在 sniffer / sniff 动作 |
| F-9.5 | NTP 直连：UDP 123 → DIRECT，时间域名绕开 fake-ip | 规则中存在 `DST-PORT,123` |
| F-9.6 | TLS 指纹：未显式指定的 TLS 节点补 `client-fingerprint: chrome` | 输出中可见 |
| F-9.7 | 出口锁定：`profile.store-selected` | 手选出口重启不丢 |
| F-9.8 | 7 个开关均可独立关闭，且默认前六开启 | 全关时输出不含任何硬化块 |

### 4.10 服务出口矩阵（P0，v1.1）

| ID | 需求 |
|---|---|
| F-10.1 | 内置 21 个服务，分四级：AI（Claude / ChatGPT / Gemini / Perplexity / Copilot）、社媒（TikTok / Instagram / X / Facebook / Reddit）、即时通讯（Telegram / WhatsApp）、电商（Amazon / eBay / AliExpress / Temu / Ozon / Shopee / TikTok Shop / Shopify / PayPal） |
| F-10.2 | 每个服务建三层组：地区组（url-test，仅本地区）/ 服务选择组（select，默认出口排第一）/ 自动组（fallback，按优先级降级） |
| F-10.3 | 地区约束：AI 服务只允许其支持地区；不支持的节点（如香港）不得进入该服务组 |
| F-10.4 | 出口可覆盖：`egress.<服务>` = 地区码 / `auto` / `direct` / `off` |
| F-10.5 | 规则优先于通用规则：服务域名规则排在基础 ruleset 之前 |
| F-10.6 | 服务可用性：没有匹配地区节点时跳过该服务并给出 warning，不生成空组 |
| F-10.7 | 默认启用全部服务（`default_enabled` = 全量）；`services` 缺省也是全部 |
| F-10.8 | 控制台服务出口面板按一级分类分选项卡（AI / 社媒 / 即时通讯 / 电商），分类内部按二级小类分组；切换选项卡不丢勾选与出口选择 |

### 4.11 环境自检（P0，v1.1）

| ID | 需求 |
|---|---|
| F-11.1 | `subclean doctor` 子命令：`-config` / `-url` / `-expect` / `-offline` / `-json` |
| F-11.2 | 配置侧检查：DNS、嗅探、IPv6、NTP 直连、兜底规则 |
| F-11.3 | 本机侧检查：时区、NTP 偏差（SNTP）、系统 DNS、全局 IPv6、出口 IP 国家 |
| F-11.4 | 一致性判定：出口国家与期望地区不符时告警 |
| F-11.5 | `GET/POST /api/doctor` 供控制台调用 |
---

## 5. 非功能需求

| 类别 | 指标 |
|---|---|
| 性能 | 1000 节点 + Mini 方案，P95 < 800ms（规则已缓存）；冷启动首转 < 3s |
| 体积 | 单二进制 ≤ 30MB（含 3.5MB 内置规则） |
| 并发 | 50 并发转换不阻塞（无全局锁，规则缓存读多写少用 RWMutex） |
| 稳定性 | 任一上游源/规则源失败不影响 200 响应（除非全部源失败） |
| 安全 | 不记录订阅 URL 完整 query（日志脱敏 token）；上传 INI ≤ 512KB；短链只允许 http(s) |
| 兼容 | `/sub` 与 `/api/convert` 参数语义与参考产品一致；旧链接换域名可用 |
| 可移植 | Windows / Linux / macOS 同二进制行为一致，路径用 `filepath` |

---

## 6. 错误语义（前后端共用）

| HTTP | 场景 | 文案示例 |
|---|---|---|
| 400 | 未填来源 | 请先添加订阅链接，或点击「试用示例」。 |
| 400 | 来源超 64 | 一次最多添加 64 个订阅或节点。 |
| 400 | 来源协议非法 | 请填写有效的订阅 URL 或节点链接，每行一个。 |
| 400 | target 非法 | 请选择支持的客户端格式。 |
| 400 | config 非法 | 请选择内置规则，或使用 http(s) 远程配置地址。 |
| 400 | 上传超限 | 规则配置不能超过 512 KB。 |
| 422 | 清洗后为空 | 没有可用节点：请检查筛选条件，以及节点协议是否兼容所选客户端。 |
| 502 | 所有来源拉取失败 | 订阅拉取失败：<host> 连接超时（已尝试 3 个来源）。 |
| 500 | 渲染异常 | 配置生成失败：<具体阶段>。 |

统一响应体：`{"error":"…"}`；`Content-Type: application/json; charset=utf-8`。

---

## 7. 成功指标

| 指标 | 目标 |
|---|---|
| 首次可用时间（下载→跑起来→转出配置） | < 5 分钟 |
| 转换成功率（有效订阅 + 合法参数） | ≥ 99% |
| 配置被客户端接受率（clash / sing-box 校验通过） | 100% |
| 脏节点拦截（剩余/过期/官网/试用） | 100%（按规则） |
| 单节点解析错误率 | < 0.5% |

---

## 8. 版本规划

| 版本 | 范围 |
|---|---|
| **v1.0（本次交付）** | 4.1–4.8 全部 P0/P1；13 套方案；clash/singbox/surge/quanx/loon/mixed/v2ray 输出；短链；上传 INI；Web 控制台；单元 + E2E 测试 |
| **v1.1（已完成）** | 4.9–4.11：安全与一致性 7 开关、服务出口矩阵（21 服务 / 4 分类 / 默认全开）、`subclean doctor`、GitHub CI + Release |
| v1.2 | 订阅分发 token、服务地区清单在线更新、节点可用性探活（可选异步）、按地区自动分组覆盖、规则集本地化编辑页 |
| v2.0 | 多租户 + 计量（对接中台事件）、配置模板市场 |

---

## 9. 验收清单（Definition of Done）

1. `go build ./...` 零错误；`go test ./...` 全绿。
2. `subclean -addr :8080` 启动后：
   - `GET /api/health` 返回 `ok:true`；
   - `GET /` 返回完整 SPA；
   - `POST /api/convert`（示例 ss 节点 + `target=clash` + `config=config/ACL4SSR_Mini.ini`）返回 YAML，且能被 YAML 解析器解析、含 proxies/proxy-groups/rules；
   - 同参数 `target=singbox` 返回合法 JSON；
   - `target=mixed` 返回可 base64 解码的节点列表；
   - `POST /api/shorten` → `GET /s/<id>` 302 到原链接；
   - `POST /api/config` → `GET /configs/<id>.ini` 原文一致。
3. 真实订阅端到端：本地起一个测试订阅服务（base64 + Clash YAML 两种），转换链路真拉真解析。
4. 清洗规则逐条有测试：include / exclude / rename / dedupe / emoji / sort / 名称唯一。
5. 规则源断网时仍有输出，且带 `x-subclean-rule-cache: stale`。
6. 错误场景命中第 6 节状态码与文案。
