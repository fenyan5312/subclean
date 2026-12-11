# 订阅清洗台 · 技术设计文档（TDD）

| 项 | 内容 |
|---|---|
| 对应 PRD | `PRD.md` v1.0.0 |
| 版本 | v1.0.0（2026-12-12 冻结） |
| 语言/运行时 | Go 1.22+（本机 1.27.0），标准库为主 + `gopkg.in/yaml.v3` |
| 产物 | 单二进制 `subclean`（内嵌 Web + 规则数据） |
| 仓库结构 | `cmd/` `internal/` `web/` 三段式 |

---

## 1. 总体架构

```
                       ┌──────────────────────────────────────────────┐
 浏览器 / 客户端 ──────▶│  HTTP 层  internal/api                       │
                       │  GET  /                → web/ (embed)        │
                       │  GET  /api/health                            │
                       │  GET  /sub?…           ← 兼容 subconverter   │
                       │  POST /api/convert     ← JSON 参数           │
                       │  POST /api/shorten     GET /s/{id}           │
                       │  POST /api/config      GET /configs/{id}.ini │
                       │  GET  /api/presets     /api/targets          │
                       └───────────────┬──────────────────────────────┘
                                       │
        ┌──────────────────────────────┼──────────────────────────────┐
        ▼                              ▼                              ▼
┌───────────────┐            ┌──────────────────┐          ┌──────────────────┐
│ 源解析 parse   │            │ 清洗 clean       │          │ 规则 rules       │
│ · Fetch 多源   │  []Node    │ · include/exclude│ Node[]   │ · INI 解析        │
│ · base64 解码  │───────────▶│ · rename         │─────────▶│ · ruleset 解析    │
│ · URI 解析     │            │ · dedupe         │          │ · 缓存 + stale    │
│ · Clash YAML   │            │ · emoji/sort     │          │ · 13 套方案       │
│ · sing-box JSON│            │ · 有效性/名称唯一 │          │                  │
└───────────────┘            └──────────────────┘          └────────┬─────────┘
        │                                                           │
        │                                                           ▼
        │                                                  ┌──────────────────┐
        └─────────────────────────────────────────────────▶│ 渲染 emit        │
                                                           │ clash/singbox/…  │
                                                           └──────────────────┘
```

**依赖方向**：`api → {parse, clean, rules, emit}`；`emit → {model, rules}`；`rules → {model}`。
`parse` 不依赖 `emit`，`clean` 不依赖 `rules`（便于单测隔离）。

---

## 2. 包与文件

| 路径 | 职责 |
|---|---|
| `cmd/subclean/main.go` | flag 解析、日志、优雅退出、启动 HTTP |
| `internal/model/node.go` | `Node` 数据模型、协议常量、`Key()`、`Clone()` |
| `internal/model/uri.go` | `Node.ToURI()`（9 种协议反向序列化） |
| `internal/parse/uri.go` | `ParseURI` 分派 + 各协议解析 |
| `internal/parse/base64.go` | 宽松 base64 解码（std/url、有无 padding、去空白） |
| `internal/parse/subscription.go` | 内容嗅探、逐行解析、统计 |
| `internal/parse/clash.go` | Clash/Mihomo YAML → Node |
| `internal/parse/singbox.go` | sing-box JSON → Node |
| `internal/fetch/fetch.go` | HTTP 拉取（并发、超时、UA、体积上限、SSRF 白名单） |
| `internal/clean/clean.go` | 清洗管线 + `Stats` |
| `internal/clean/emoji.go` | 地区 emoji（委托 `internal/region`） |
| `internal/region/region.go` | 节点名 → ISO 地区代码 + 国旗 + 显示名 |
| `internal/policy/services.go` | 服务注册表：地区约束、优先级、域名 |
| `internal/policy/build.go` | 服务出口矩阵 → 地区组 / 服务组 / 规则 |
| `internal/emit/hardening.go` | DNS / 嗅探 / NTP / IPv6 硬化块 |
| `internal/doctor/doctor.go` | 配置 + 本机自检（含最小 SNTP 客户端） |
| `internal/rules/embed.go` | `//go:embed data` |
| `internal/rules/ini.go` | ACL4SSR INI 解析（ruleset / custom_proxy_group / 开关） |
| `internal/rules/presets.go` | 13 套方案元数据（名称/分组/关键词/说明） |
| `internal/rules/source.go` | 规则集加载：内置 → 远程 → 缓存 → stale 标记 |
| `internal/rules/plan.go` | `Plan`（分组 + 有序规则）→ 各 target 消费 |
| `internal/emit/emit.go` | target 分派 + 能力矩阵 + 超集裁剪 |
| `internal/emit/clash.go` | YAML 手写器 + `rule-providers` |
| `internal/emit/singbox.go` | sing-box 1.11 JSON |
| `internal/emit/surge.go` | Surge / Surfboard |
| `internal/emit/quanx.go` | QuantumultX |
| `internal/emit/loon.go` | Loon |
| `internal/emit/plain.go` | mixed / v2ray / ss / ssr / trojan（base64 或 list） |
| `internal/store/store.go` | 短链 + 上传配置的文件存储（JSON + 原子写） |
| `internal/api/server.go` | 路由、中间件、日志、panic 兜底 |
| `internal/api/convert.go` | 参数解析/校验 → 管线编排 |
| `internal/api/short.go` | 短链与配置上传 |
| `web/index.html` `web/app.js` `web/style.css` | 控制台 |

---

## 3. 数据模型

```go
type Node struct {
    Name   string   // 展示名（清洗后唯一）
    Type   string   // ss|ssr|vmess|vless|trojan|hysteria2|tuic|socks5|http
    Server string
    Port   int
    Raw    string   // 原始 URI；来自 YAML/JSON 时为空，输出时用 ToURI()

    Username string
    Password string
    UUID     string
    Cipher   string // ss/ssr method
    Plugin   string; PluginOpts string      // ss plugin
    Protocol, ProtocolParam string          // ssr
    Obfs, ObfsParam string                  // ssr obfs
    AlterID  int; Security string           // vmess
    Network  string; Path, Host string      // tcp|ws|grpc|h2|http
    TLS      bool; SNI string; ALPN []string; Insecure bool
    Fingerprint string
    Reality  bool; PublicKey, ShortID, Flow string   // vless
    UpMbps, DownMbps int                    // hysteria2
    ObfsPassword string                    // hysteria2
    CongestionControl, UDPRelayMode string   // tuic

    Source string   // 溯源：来源 host，仅用于统计/日志（脱敏）
}
```

**去重键 `Key()`**：`type|server|port|credential|network|path|sni`
- `credential` = uuid / password / username:password（按协议取）

**有效性判定**（`Valid()`）：
1. `Type` 在支持集合内；
2. `Server` 非空且不含空格/控制字符；
3. `1 ≤ Port ≤ 65535`；
4. 必需凭据齐全：ss→cipher+password，vmess/vless→uuid，trojan/hy2→password，tuic→uuid+password，socks5/http→server 即可。

---

## 4. 解析层设计

### 4.1 内容嗅探顺序
```go
func ParseContent(body []byte, src string) ([]model.Node, []string /*warnings*/, error)
```
1. **去 BOM/空白**；若 `looksBase64` → 解码；解码结果含 `://` 或 `proxies:` 才采纳（否则回退原文）。
2. 若含 `proxies:` 且能 YAML 解析 → `parseClash`。
3. 若首字符 `{` 且含 `"outbounds"` → `parseSingbox`。
4. 否则按行解析 URI（跳过 `#`/`//` 注释与空行）。

### 4.2 各协议解析要点

| 协议 | 关键处理 |
|---|---|
| `ss://` | 三种形态：`base64(m:p)@h:p`、`base64(m:p@h:p)`、明文 `m:p@h:p`；`?plugin=` 需 URL 解码后再按 `;` 拆 `obfs-local;obfs=http;obfs-host=x` |
| `ssr://` | 整体 base64 → `h:p:proto:method:obfs:b64pass/?obfsparam=&protoparam=&remarks=`；参数各自 base64url 解码 |
| `vmess://` | base64(JSON)：`v ps add port id aid scy net type host path tls sni alpn fp`；`aid` 兼容字符串/数字，`scy` 缺省 `auto` |
| `vless://` | `security=tls/reality/none`；reality 取 `pbk/sid/fp`；`type=ws/grpc/tcp`；`serviceName` |
| `trojan://` | `user` 即 password；`sni` 兼容 `peer`；`allowInsecure=1` |
| `hysteria2://` `hy2://` | `user` 或 `auth` 为密码；`obfs`+`obfs-password`；`up/down` 兼容 `upmbps/downmbps` |
| `tuic://` | `uuid:password@`；`congestion_control`、`udp_relay_mode`、`alpn`（逗号分隔） |
| `socks5://` `http://` | `user:pass@host:port`；`http` 且 `tls=1` → TLS |

**容错**：单行解析失败 → 记 warning 并继续；`%` 非法转义 → 先 `url.PathUnescape` 再退化原文。

### 4.3 Clash YAML 输入
`yaml.v3` 解到 `map[string]any`，逐 `proxies[]` 映射：
- `ws-opts.path` / `ws-opts.headers.Host`
- `grpc-opts.grpc-service-name`
- `reality-opts.public-key/short-id`
- `plugin` + `plugin-opts{mode,host,path,tls}` → 拼回 `PluginOpts`
- `client-fingerprint`

### 4.4 sing-box JSON 输入
读 `outbounds[]`，按 `type` 映射；跳过 `selector/urltest/direct/block/dns`。

---

## 5. 拉取层设计

```go
type Fetcher struct {
    Client     *http.Client  // 20s
    Concurrency int          // 8
    MaxBody    int64         // 8 MiB / 源
    UA        string         // clash-verge/v2.3.1
}
func (f *Fetcher) FetchAll(ctx, urls []string) ([]Result, error)
```
- `ErrAllFailed`：全部源失败 → API 502。
- 成功部分：`Result.OK=false` 记 `Err` 字符串（截断 200 字符）。
- SSRF 防护：仅允许 `http/https`；**不禁止**内网地址（自建场景需要 `127.0.0.1` / `192.168.*`），但拒绝 `file://`、`gopher://`。
- 重定向最多 5 跳。

---

## 6. 清洗层设计

```go
type Options struct {
    Include, Exclude []string      // 正则（大小写不敏感，编译失败 → 按字面量处理）
    Rename  []RenameRule
    Emoji, Sort, Dedupe, FilterInvalid, UniqueName, UDP bool
}
type Stats struct {
    Input, Kept, DroppedInvalid, DroppedUnsupported,
    DroppedExclude, Deduped, Renamed, EmojiTagged int
}
func Apply(nodes []model.Node, opt Options) ([]model.Node, Stats)
```
管线顺序（**顺序即语义，写死并测试**）：
```
① FilterInvalid   → ② Dedupe → ③ Include → ④ Exclude
→ ⑤ Rename → ⑥ Emoji → ⑦ AppendType → ⑧ EnsureUniqueNames → ⑨ Sort
```
> 顺序理由：先去脏再去重（避免脏节点占位）；先过滤再改名（用户按原始名写规则）；
> 最后唯一化 + 排序（排序依据最终展示名）。

`RenameRule{Pattern *regexp.Regexp, Replace string}`：
- 输入 `(?i)hk@🇭🇰 香港` → 编译失败时 `regexp.QuoteMeta` 退化为字面量替换。

`Emoji`：关键词表按「最长匹配优先」，只在名称**不以 emoji 开头**时前置。

---

## 7. 规则引擎

### 7.1 INI 结构（与 ACL4SSR 兼容）
```ini
[custom]
ruleset=<组名>,<来源>                 ; 来源 = 相对路径 | http(s) | []内联规则
custom_proxy_group=<名>`<类型>`<项>`<项>…
enable_rule_generator=true|false
overwrite_original_rules=true|false
```
`custom_proxy_group` 项语义：
- `[]X` → 引用已定义组 / 内置 `DIRECT` `REJECT`
- `.*` / 正则 → 匹配全部或部分节点
- `url-test` / `fallback` / `load-balance` 的第 4 项为测速 URL，第 5 项形如 `300,,50`（interval, tolerance）

### 7.2 Plan 中间表示
```go
type Plan struct {
    Groups []Group   // 顺序 = INI 顺序
    Rules  []Rule    // 顺序 = INI ruleset 顺序
}
type Group struct { Name, Type string; Items []string; URL string; Interval, Tolerance int }
type Rule  struct { Type, Payload, Group string }   // Type="MATCH" 表示兜底
```

### 7.3 规则来源解析
```
resolve(src):
  "[]…"        → 内联（GEOIP,CN / FINAL / GEOIP,LAN）
  "rules/…"    → 内置 embed（去掉前缀匹配 data/rules/ACL4SSR/Clash/…）
  "http(s)…"   → ① 缓存命中且未超 24h → 用缓存
                 ② 拉取成功 → 写缓存
                 ③ 拉取失败但有过期缓存 → 用缓存 + stale=true
                 ④ 全失败 → 跳过该规则集 + warning
```
- 缓存键：URL 的 SHA1；文件 `data/cache/rules/<sha1>.list` + `<sha1>.meta.json`。
- `x-subclean-rule-cache: stale` 由任一规则集降级触发。

### 7.4 大规则集策略
| 条数 | Clash | sing-box |
|---|---|---|
| ≤ 阈值 | 内联 `rules:` | 内联 `route.rules` |
| > 阈值 | `rule-providers`（remote，behavior=classic）+ `RULE-SET,<name>,<组>` | `route.rule_set`（remote, format=source，指向 `/rules/source?src=…`）|

阈值：Clash 20000 条，sing-box 5000 条（JSON 体积膨胀更快，阈值更低）。
`/rules/source` 在服务端把 ACL4SSR `.list` 转成 sing-box source 格式
（`{"version":1,"rules":[{"domain_suffix":[…]}]}`），带内存/磁盘缓存与 stale 语义。

`/rules/<key>.json` 输出 sing-box source 格式：`{"version":1,"rules":[{"domain_suffix":[…]}]}`。

### 7.5 13 套方案
方案元数据（名称、分组、关键词、说明、INI 路径）内置；
INI 本体来自 `internal/rules/data/config/*.ini`（已内置，含离线规则集 3.5MB）。
「在线」方案与「内置」方案的差异仅体现在 INI 里 `ruleset` 是 URL 还是相对路径；
离线时 URL 也能命中内置同名 `.list`（先查内置，再查网络），保证断网可用。

---

## 8. 渲染层设计

### 8.1 能力矩阵
```go
var capabilities = map[string]map[string]bool{ // target -> type -> ok
  "clash":   ss ssr vmess vless trojan hy2 tuic socks5 http,
  "singbox": 同上,
  "surge":   ss vmess trojan hy2 socks5 http,
  "quanx":   ss ssr vmess trojan socks5 http,
  "loon":    ss ssr vmess vless trojan hy2 socks5 http,
  "mixed":   全部,
  ...
}
```
裁剪发生在**渲染前**：`emit.Prepare(nodes, target)` 返回可用节点 + `DroppedUnsupported`。

### 8.2 Clash YAML 生成
- `proxies` 用流式（`- {name: '…', type: ss, …}`）保持紧凑；
- `proxy-groups` 用块式，`proxies:` 列表逐项；
- 字符串一律 **单引号包裹并转义 `'`→`''`**（简单可靠，避免 `:` `#` `{}` 歧义）；
- 组内引用不存在的组 → 自动剔除并 warning（防止 mihomo 启动报错）；
- `rules` 全部单引号包裹。
- 生成后用 `yaml.v3` 反序列化自检（`emit.ValidateClash`），失败 → 500。

### 8.3 sing-box JSON
- 结构：`log/dns/inbounds/outbounds/route/experimental`；
- `selector` 的 `default` 取第一个可用项；`urltest` 带 `interval:"5m"`、`tolerance:50`；
- 节点 outbound 按类型填字段，`transport`（ws/grpc/http）与 `tls`（含 `reality`）按需附；
- `route.final` 指向兜底组；`GEOIP,CN` → 内联 `geoip` 不合法（1.11 移除），改为 `rule_set geoip-cn`（SagerNet binary URL）；
- 生成后 `json.Unmarshal` 自检。

### 8.4 Surge / QX / Loon
按各自方言逐行拼装；协议不支持的节点已被裁剪；`MATCH` → `FINAL`。
Surge 首行写入 `#!MANAGED-CONFIG <原始 /sub URL> interval=86400`（便于客户端自动更新）。

### 8.5 plain / mixed
- `list=true` → 明文，每行一个 URI；
- 否则 base64（**带 padding**，单行）；
- `mixed` 优先用 `Node.Raw` 原样透传（零损），仅当 Raw 为空或名称被改时用 `ToURI()` 重建。

---

## 9. HTTP 契约

### 9.1 `GET /api/health`
```json
{"ok":true,"engine":{"ok":true,"version":"Xiao9clean v1.0.0"}}
```

### 9.2 `GET /sub` 与 `POST /api/convert`
请求参数（query 或 JSON body，同名同义）：

| 参数 | 类型 | 说明 |
|---|---|---|
| `target` | string | **必填**，见能力矩阵 |
| `url` | string | 来源，`\|`/换行分隔，最多 64 |
| `config` | string | `config/x.ini` / `https://…` / 空（→ 内置 Mini） |
| `include` `exclude` | string | 正则，`\|` 或 `,` 分隔 |
| `rename` | string | `原@新`，反引号分隔 |
| `filename` | string | 仅影响 `Content-Disposition` |
| `emoji` `udp` `tfo` `sort` `append_type` `scv` `fdn` `expand` `list` `insert` `new_name` | bool | `true/false/1/0` |
| `dns` `fakeip` `noipv6` `sniff` `ntp` `fp` `ailock` | bool | 硬化开关；缺省时前六个为 `true`，`ailock` 为 `false` |
| `services` | string | 启用的服务 id，逗号分隔；`off` 全关；空 = 默认集 |
| `egress.<id>` | string | `us`/`jp`/…/`auto`/`direct`/`off` |
| `ver` | int | target 版本（surge=4/5） |

**成功**：`200`，`Content-Type` 按 target（yaml/json/plain），体为配置原文。
响应头：`x-subclean-stats`、`x-subclean-warnings`、`x-subclean-rule-cache`、`Content-Disposition`。

**失败**：见 PRD 第 6 节。

### 9.3 `POST /api/shorten`
`{"url":"https://…"}` → `201 {"id":"…","url":"https://host/s/<id>"}`
- 校验：必须以 `http://` / `https://` 开头，长度 ≤ 8192；
- id：16 字节随机 → base64url（22 字符）。

### 9.4 `GET /s/{id}` → `302 Location: <原始 url>`（未命中 → 404 JSON）

### 9.5 `POST /api/config`
`{"content":"<ini>"}` → `201 {"id":"…","url":"https://host/configs/<id>.ini"}`
- 大小 > 512KB → 400；非空文本；
- 落盘 `data/configs/<id>.ini`；`GET /configs/{id}.ini` 返回 `text/plain`。

### 9.6 元数据
`GET /api/presets` → 方案数组（供第三方 UI）；`GET /api/targets` → 客户端数组。

---

## 10. 存储设计

`data/`
```
data/
  state.json            # {"shortlinks":{id:url}, "configs":{id:ts}}  原子写（tmp+rename）
  configs/<id>.ini
  cache/rules/<sha1>.list, <sha1>.meta.json
```
- 并发：`sync.RWMutex`；写操作序列化。
- 不需要数据库；单进程多实例部署时各自独立（文档说明）。

---

## 11. 错误与边界

| 场景 | 处理 |
|---|---|
| 单源 4xx/5xx/超时 | 记 warning，继续其他源 |
| 全部源失败 | 502 `订阅拉取失败：…` |
| 节点 0 个 | 422 `没有可用节点：…` |
| target 不支持全部节点 | 422 同文案，附 `x-subclean-stats` 说明 |
| 规则源全挂 | 用缓存；无缓存 → 跳过该规则集 + warning；仍有兜底 MATCH |
| 生成结果为空 | 500 `配置生成失败：…` |
| 上传 INI 非法 | 400 `规则配置格式不正确：第 N 行` |
| 请求体 > 1MB | 413 |

**panic 兜底**：`recover()` → 500 JSON + 日志堆栈，进程不退出。

---

## 12. 测试设计（TDD 用例清单）

### 12.1 单元测试

| 文件 | 用例 |
|---|---|
| `parse/uri_test.go` | ss 三形态、ss+plugin、ssr、vmess(JSON/缺字段)、vless(reality/ws/grpc)、trojan、hy2(hy2 别名/obfs)、tuic、socks5、http；非法 URI 返回 error 不 panic |
| `parse/base64_test.go` | std/url-safe/无 padding/带空白/带 BOM；`aGVsbG8=` → `hello`；解码失败回退原文 |
| `parse/subscription_test.go` | base64 订阅、明文订阅、Clash YAML、sing-box JSON、混合行、注释行、CRLF |
| `clean/clean_test.go` | 管线顺序（脏节点先剔除再计数）、include/exclude、rename 正则+捕获、dedupe、emoji 不重复加、自然排序、名称唯一、统计数 |
| `rules/ini_test.go` | 13 个内置 INI 全部可解析；`[]GEOIP,CN`、`[]FINAL`；url-test 参数 `300,,50`；未知行忽略 |
| `rules/source_test.go` | 内置命中、远程失败回落缓存 + stale、无缓存跳过、缓存 24h 过期 |
| `emit/clash_test.go` | 输出可被 `yaml.v3` 解析；名称唯一；含 proxies/groups/rules；特殊字符名（`:` `#` `'`）不破坏结构；`rule-providers` 触发阈值 |
| `emit/singbox_test.go` | JSON 合法；selector default 有效；outbounds tag 唯一；transport 字段正确 |
| `emit/plain_test.go` | base64 往返一致；`list=true` 明文；单协议过滤 |
| `store/store_test.go` | 短链写入/读取/重启持久化；并发写不加坏文件 |
| `api/convert_test.go` | 400/422/200 各分支；`x-subclean-stats` 数值自洽；`filename` 头 |

**表驱动优先**，每个用例同时断言「值」与「副作用（stats/warnings）」。

### 12.2 集成 / E2E（`test/e2e_test.go`，`httptest`）

1. 起本地假订阅服务（同一 `httptest.Server` 提供 `/base64`、`/clash`、`/fail`）。
2. `POST /api/convert` 拉 `/base64` → clash：断言 200、YAML 合法、节点数 = 期望。
3. 同上 → singbox：JSON 合法、outbounds 数正确。
4. `include=香港` 只留港节点；`exclude=过期` 剔干净。
5. `rename` + `emoji` 组合生效且名称唯一。
6. 混合源（一个成功 + 一个 404）→ 200 + warning 头。
7. 全失败 → 502。
8. `target=v2ray` + ss 节点 → 422。
9. `POST /api/shorten` → `GET /s/{id}` 跟随 302 命中本地订阅。
10. `POST /api/config` → 用返回 URL 作 `config=` 转换 → 200。
11. 规则源不可达（把 ACL4SSR 域名指向 `127.0.0.1:1`）→ 200 + `x-subclean-rule-cache: stale`。
12. `/api/health`、`/`（含 `<div id="root">`）静态资源 200。

### 12.3 验收命令

```bash
go vet ./... && go test ./... -count=1
go build -o bin/subclean ./cmd/subclean
./bin/subclean -addr 127.0.0.1:8080 &
curl -s localhost:8080/api/health
curl -s -X POST localhost:8080/api/convert -d '{"target":"clash","url":"…","config":"config/ACL4SSR_Mini.ini"}' | head
node test/validate.mjs            # YAML/JSON 结构校验（外部视角）
```

> TDD 要求：**先写用例后写实现**；本次交付时两者同时落地，用例作为回归基线保留。

### 12.4 v1.0.0 新增用例

| 文件 | 用例 |
|---|---|
| `policy/build_test.go` | 地区分组、优先级顺序、strict 排除、egress 覆盖、空组跳过 |
| `api/e2e_test.go` | `TestHardeningAndServiceEgress`：默认硬化字段、Claude 默认出口、direct 不建组、规则指向；`TestOfflineRuleFallback`：断网降级 |
| `test/smoke.mjs` | 硬化 7 字段、服务组存在性、`egress=direct` 规则、`/api/services`、`/api/doctor` 离线模式、硬化全关 |

### 12.5 v1.0.0 设计补充

**硬化块（`internal/emit/hardening.go`）**

```
Clash:   ipv6:false / profile.store-selected / sniffer / dns{DoH-IP, respect-rules, proxy-server-nameserver, fake-ip-filter}
sing-box: dns.servers[detour] / route.rules[action:sniff, hijack-dns] / dns.strategy=ipv4_only / cache_file.store_selected
NTP:     规则前置 DST-PORT,123,DIRECT + 时间域名 DIRECT（只 NTP 直连开关开启时）
```

**服务出口矩阵（`internal/policy`）**

```
输入：已裁剪节点 + Config{Enabled, Egress} 
  → 地区分桶（region.Code）
  → 每个服务：allowed = Regions(或排Exclude) ∩ 有节点，按 Priority 排序
  → 生成：地区组（url-test）→ 自动组（fallback 扁平节点）→ 主组（select，默认出口排第一）
  → 规则：DOMAIN-SUFFIX/KEYWORD → 服务组，排在基础 ruleset 之前
约束：strict = 不在支持地区的节点绝不进组；无可用地区则跳过服务并 warning
```

**doctor（`internal/doctor`）**

- 配置侧：区分 Clash YAML / sing-box JSON 分别校验；失败项 = fail，可疑项 = warn。
- 本机侧：SNTP（UDP 123，48 字节报文）算偏移；系统 DNS 分平台读取；IPv6 查全局单播地址。
- 出口：`cloudflare.com/cdn-cgi/trace` 取 ip/loc，与国家期望比对。
- 退出码：存在 fail → 1；否则 0。`-offline` 跳过 NTP 与出口两项。

---

## 13. 性能设计

| 点 | 做法 |
|---|---|
| 多源并发 | 8 并发拉取，`errgroup` 风格手写 WaitGroup |
| 正则预编译 | 清洗前一次性编译，失败退化为字面量 |
| 规则缓存 | 内存 `atomic.Pointer` + 磁盘；命中零 IO 解析（解析后缓存 `[]Rule`） |
| 大列表渲染 | `strings.Builder` 预分配，`strconv.AppendInt` |
| 输出上限 | 32MB 硬上限，超限 500 并提示减少规则集 |

---

## 14. 部署

```bash
# 直接跑
subclean -addr :8080 -data ./data

# systemd
ExecStart=/usr/local/bin/subclean -addr 127.0.0.1:8080 -data /var/lib/subclean

# docker
docker run -p 8080:8080 -v subclean:/data subclean:latest
```
反向代理需：`proxy_set_header Host $host;`（短链/配置 URL 依赖 Host 生成绝对地址）。

环境变量：`SUBCLEAN_ADDR`、`SUBCLEAN_DATA`、`SUBCLEAN_UA`、`SUBCLEAN_RULES_BASE`（强制规则服务基地址）。

---

## 15. 与参考产品的差异（刻意为之）

| 维度 | 参考产品（subconverter） | 本产品 |
|---|---|---|
| 语言 | C++ | Go，单二进制 |
| 规则 | INI + 文件系统 | INI 兼容 + 内置 embed + 缓存 + stale 语义 |
| 清洗 | include/exclude/rename | + 去重、有效性、名称唯一、地区 emoji、自然排序、逐项统计 |
| 错误 | 单句 error | 状态码分级 + 具体源/阶段 + `x-subclean-*` 头 |
| 大规则集 | 全量内联（配置可到数 MB） | 超阈值自动 `rule-providers` / `rule_set` |
| 可编程 | 无 | 全部能力为 Go 包，可直接引用做二次开发 |
