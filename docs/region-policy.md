# 地区禁选依据

> 原则：**只有拿到平台官方地区清单，才做禁选。** 拿不到官方清单的服务一律不禁选，
> 只保留默认优先级（`Priority`），出口由用户自行选择。
> 所有禁选都记录来源 URL 与核对日期，可用 `docs/region-policy.md` 复核。

核对日期：**2026-12-12**

---

## 1. 已核对并启用禁选的服务

### Claude（Anthropic）

- 来源：<https://www.anthropic.com/supported-countries>
- 页面标题：Supported Regions Policy（Effective Nov 12, 2026）
- 原文要点：产品仅在列出的国家/地区可用；**未列出的国家/地区不支持**，
  包括「人在不支持地区使用」「实体注册在不支持地区」「被不支持地区实体控股」。

本机地区表中的结论：

| 结论 | 地区 |
|---|---|
| **禁选** | 🇭🇰 香港、🇲🇴 澳门、🇨🇳 中国、🇷🇺 俄罗斯、🇧🇾 白俄罗斯 |
| 可用 | 🇹🇼 台湾、🇯🇵 日本、🇸🇬 新加坡、🇺🇸 美国、🇰🇷 韩国、🇬🇧 英国、🇩🇪 德国、🇫🇷 法国、🇳🇱 荷兰、🇨🇦 加拿大、🇦🇺 澳大利亚、🇮🇳 印度、🇹🇷 土耳其、🇧🇷 巴西、🇦🇷 阿根廷、🇲🇾 马来西亚、🇹🇭 泰国、🇻🇳 越南、🇵🇭 菲律宾、🇮🇩 印尼、🇦🇪 阿联酋、🇿🇦 南非、🇨🇭 瑞士、🇸🇪 瑞典、🇮🇹 意大利、🇪🇸 西班牙、🇵🇱 波兰、🇺🇦 乌克兰、🇮🇱 以色列、🇳🇿 新西兰、🇮🇪 爱尔兰、🇰🇿 哈萨克斯坦、🇲🇽 墨西哥 |

> 注意：**台湾在官方列表内**，可以正常选用；香港、澳门不在列表内。
> — `internal/policy/services.go` → `claude.Exclude = [hk, mo, cn, ru, by]`

### ChatGPT（OpenAI）

- 来源：<https://help.openai.com/en/articles/7947663-chatgpt-supported-countries>
- 原文要点：只有在列表中的国家/地区支持访问；不在列表中会被拒绝或封号。
- 结论与本机地区表一致：**香港、澳门、中国大陆、俄罗斯、白俄罗斯禁选**；台湾可用。
- `chatgpt.Exclude = [hk, mo, cn, ru, by]`

### Gemini（Google）

- 来源：<https://support.google.com/gemini/answer/13575153>
- 原文要点：Gemini web app 覆盖 230+ 国家/地区；列表中含
  `Mainland China (Workspace only)`、`Hong Kong`、`Taiwan`、`Macau`；俄罗斯、白俄罗斯不在列表。
- 结论：**中国大陆（仅 Workspace）、俄罗斯、白俄罗斯禁选**；**香港、澳门、台湾可用**。
- `gemini.Exclude = [cn, ru, by]`

---

## 2. 未做禁选的服务（没有官方清单）

以下服务只做了「独立分组 + 默认优先级」，**不禁选任何地区**：

| 分类 | 服务 | 原因 |
|---|---|---|
| AI | Perplexity、GitHub Copilot | 未取得官方地区清单 |
| 社媒 | TikTok、Instagram、X、Facebook、Reddit、Telegram、WhatsApp | 未取得官方地区清单 |
| 电商 | Amazon、eBay、AliExpress、Temu、Ozon、Shopee、TikTok Shop、Shopify、PayPal | 未取得官方地区清单 |

如果后续拿到官方页面，按同样格式补充 `Regions`/`Exclude` 与 `RegionSource` 即可，代码无需改动。

---

## 3. 实现位置

| 文件 | 作用 |
|---|---|
| `internal/policy/services.go` | 服务注册表：分类、地区约束、`RegionSource`、`RegionChecked` |
| `internal/policy/build.go` | 按约束生成地区组/服务组；禁选地区回退并告警 |
| `/api/services` | 返回每个服务的 `supported` 地区列表，前端据此渲染红色「禁选」 |
| `web/app.js` | 禁选地区仍显示在下拉框内，`disabled` + 红色标注 |

## 4. 前端行为

- 下拉框始终展示全部地区；
- 当前服务不支持的地区显示为 `🇭🇰 香港（禁选）`，红色、不可选；
- 历史配置里如果存了禁选地区，加载时自动回退到「自动」；
- 后端再做一层兜底：即使绕过前端传入禁选地区，也会回退到可用地区并写 warning。
