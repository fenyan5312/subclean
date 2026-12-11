# 订阅清洗台 · SubClean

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

### 参数（`/sub` 与 `/api/convert` 通用）

| 参数 | 说明 |
|---|---|
| `target` | **必填**，见上表 |
| `url` | 来源，`\|` 或换行分隔 |
| `config` | `config/xxx.ini` / `https://…` / 空（默认内置精简） |
| `include` `exclude` `rename` | 清洗规则 |
| `emoji` `udp` `tfo` `sort` `append_type` `scv` `fdn` `expand` `list` `insert` `new_name` | 开关 |
| `filename` | 下载文件名 |
| `ver` | 客户端版本（surge=4/5） |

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
