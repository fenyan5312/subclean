package rules

import "strings"

// Preset 是一套规则方案的元数据。
type Preset struct {
	Key         string   `json:"key"`     // config/ACL4SSR_Mini.ini
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Group       string   `json:"group"`
	Keywords    string   `json:"keywords,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Coverage    string   `json:"coverage,omitempty"`
	Strategy    string   `json:"strategy,omitempty"`
	Audience    string   `json:"audience,omitempty"`
	Online      bool     `json:"online"`
	Default     bool     `json:"default,omitempty"`
}

var presets = []Preset{
	{
		Key: "config/ACL4SSR_Online.ini", Name: "在线标准",
		Description: "常用服务独立分流，兼顾自动选择与广告拦截",
		Group:       "在线规则 · 常用",
		Keywords:    "标准 自动测速 自动选择 去广告 苹果 Apple 微软 Microsoft Telegram 电报 Google FCM 媒体",
		Tags:        []string{"自动选择", "常用服务", "广告拦截"},
		Coverage:    "苹果、微软、Telegram、国外媒体和 Google FCM 推送分别设置策略；包含国内直连、广告拦截与应用净化。",
		Strategy:    "支持手动选节点和自动选择。自动选择定时测试延迟，各服务可独立指定节点或直连。",
		Audience:    "适合日常使用，希望常用服务各自分流，并在转换时获取 ACL4SSR 在线规则。",
		Online:      true,
	},
	{
		Key: "config/ACL4SSR_Online_Mini.ini", Name: "在线精简",
		Description: "保留 5 个基本分组，日常分流更简单",
		Group:       "在线规则 · 常用",
		Keywords:    "Mini 精简 自动测速 自动选择 去广告 Telegram 电报 媒体",
		Tags:        []string{"自动选择", "精简分组", "广告拦截"},
		Coverage:    "保留节点选择、自动选择、全球直连、全球拦截和漏网之鱼；Telegram 与国外媒体统一使用节点选择。",
		Strategy:    "支持手动选择和按延迟自动选择；不包含故障转移或负载均衡组。",
		Audience:    "适合想要基础国内外分流、去广告，又不想管理大量应用分组的用户。",
		Online:      true,
	},
	{
		Key: "config/ACL4SSR_Online_Full.ini", Name: "在线全分组",
		Description: "AI、视频与游戏独立分流，按地区选择节点",
		Group:       "在线规则 · 常用",
		Keywords:    "Full 全分组 自动测速 自动选择 去广告 AI OpenAI ChatGPT YouTube Netflix 哔哩哔哩 巴哈姆特 Telegram Bing OneDrive 微软 苹果 游戏 网易音乐 香港 台湾 新加坡 日本 美国 韩国",
		Tags:        []string{"应用分流", "地区分组", "自动选择"},
		Coverage:    "AI 平台、YouTube、Netflix、哔哩哔哩、Telegram、游戏、Bing、OneDrive、苹果等独立分流；包含基础广告拦截与应用净化。",
		Strategy:    "支持手动和自动选择；按节点名称归入香港、台湾、新加坡、日本、美国、韩国分组，各地区可自动测试延迟。",
		Audience:    "适合为 AI、视频、游戏等服务分别选择节点，并按地区管理订阅。",
		Online:      true,
	},
	{
		Key: "config/ACL4SSR_Online_Full_AdblockPlus.ini", Name: "在线全分组 · 增强去广告",
		Description: "完整应用分流，增加广告与隐私拦截规则",
		Group:       "在线规则 · 进阶",
		Keywords:    "Full AdblockPlus 全分组 增强去广告 隐私 追踪 EasyList EasyListChina EasyPrivacy AI OpenAI ChatGPT YouTube Netflix 游戏 地区 自动测速 自动选择 故障转移 负载均衡",
		Tags:        []string{"增强拦截", "隐私防护", "多种策略"},
		Coverage:    "保留完整应用与地区分组，在基础广告规则上增加 EasyList、EasyList China 和 EasyPrivacy，可分别设置广告与隐私拦截策略。",
		Strategy:    "支持手动选择、自动选择、故障转移和负载均衡；地区组支持自动测试延迟。",
		Audience:    "适合需要细分应用，并希望增加广告和追踪域名拦截的用户；可在客户端调整各拦截组。",
		Online:      true,
	},
	{
		Key: "config/ACL4SSR_Online_Full_MultiMode.ini", Name: "在线全分组 · 多模式",
		Description: "完整分流，按需使用故障转移或负载均衡",
		Group:       "在线规则 · 进阶",
		Keywords:    "Full MultiMode 全分组 多模式 AI OpenAI ChatGPT YouTube Netflix 游戏 地区 自动测速 自动选择 故障转移 负载均衡 去广告",
		Tags:        []string{"应用分流", "故障转移", "负载均衡"},
		Coverage:    "保留 AI、视频、游戏等完整应用分流与地区分组；使用基础广告拦截和应用净化，不含 EasyList 与 EasyPrivacy 扩展。",
		Strategy:    "可选按延迟自动选择、按顺序切换可用节点的故障转移，或将不同连接分配到多个节点的负载均衡。",
		Audience:    "适合节点较多、需要备用切换或分担连接，同时希望各应用独立选择策略的用户。",
		Online:      true,
	},
	{
		Key: "config/ACL4SSR_Online_NoAuto.ini", Name: "在线标准 · 手动选择",
		Description: "常用服务仍独立分流，节点由你手动选择",
		Group:       "在线规则 · 进阶",
		Keywords:    "NoAuto 标准 手动选择 无自动测速 去广告 苹果 Apple 微软 Microsoft Telegram 电报 Google FCM 媒体",
		Tags:        []string{"手动选择", "常用服务", "广告拦截"},
		Coverage:    "与在线标准采用相同分流范围：苹果、微软、Telegram、国外媒体、Google FCM，以及国内直连、广告拦截与应用净化。",
		Strategy:    "移除自动选择组，各服务手动指定节点或直连；不包含自动测速、故障转移和负载均衡组。",
		Audience:    "适合已有固定常用节点，希望自行控制各服务出口的用户。",
		Online:      true,
	},
	{
		Key: "config/ACL4SSR_Full.ini", Name: "内置全分组",
		Description: "AI、视频与游戏独立分流，按地区选择节点",
		Group:       "内置规则",
		Keywords:    "Full 全分组 默认 自动测速 自动选择 去广告 AI OpenAI ChatGPT YouTube Netflix 哔哩哔哩 巴哈姆特 Telegram Bing OneDrive 微软 苹果 游戏 网易音乐 香港 台湾 新加坡 日本 美国 韩国",
		Tags:        []string{"应用分流", "地区分组", "自动选择"},
		Coverage:    "AI 平台、YouTube、Netflix、哔哩哔哩、Telegram、游戏、Bing、OneDrive、苹果等独立分流；包含国内直连、广告拦截与应用净化。",
		Strategy:    "支持手动和自动选择；按节点名称归入香港、台湾、新加坡、日本、美国、韩国分组，各地区可自动测试延迟。",
		Audience:    "适合为各应用和地区独立选择节点；直接使用引擎随附的本地规则，无需在线下载规则文件。",
	},
	{
		Key: "config/ACL4SSR.ini", Name: "内置标准",
		Description: "自动选择与去广告，常用服务分别设置节点",
		Group:       "内置规则",
		Keywords:    "标准 自动测速 自动选择 去广告 苹果 Apple 微软 Microsoft Telegram 电报 国外媒体",
		Tags:        []string{"自动选择", "常用服务", "广告拦截"},
		Coverage:    "苹果、微软、Telegram 与国外媒体独立分流；国内域名、中国 IP 和局域网默认直连，包含广告拦截与应用净化。",
		Strategy:    "支持手动选择和定时测试延迟的自动选择；各服务可独立设置节点或直连。",
		Audience:    "适合日常使用，直接使用转换引擎随附的规则文件；规则版本随引擎维护。",
	},
	{
		Key: "config/ACL4SSR_Mini.ini", Name: "内置精简",
		Description: "基本分流、自动选择和去广告，分组更少",
		Group:       "内置规则",
		Keywords:    "Mini 精简 自动测速 自动选择 去广告 Telegram 电报 媒体",
		Tags:        []string{"自动选择", "精简分组", "广告拦截"},
		Coverage:    "保留节点选择、自动选择、全球直连、全球拦截和漏网之鱼 5 个组；Telegram、国外媒体统一使用节点选择。",
		Strategy:    "支持手动选择和按延迟自动选择；不设苹果、微软等应用独立策略组。",
		Audience:    "适合需要简单分流与去广告，希望使用引擎内置规则、减少分组操作的用户。",
		Default:     true,
	},
	{
		Key: "config/ACL4SSR_Mini_NoAuto.ini", Name: "内置精简 · 手动选择",
		Description: "保留 4 个基本分组，不自动测试节点延迟",
		Group:       "内置规则",
		Keywords:    "Mini NoAuto 精简 手动选择 无自动测速 去广告",
		Tags:        []string{"手动选择", "精简分组", "广告拦截"},
		Coverage:    "保留节点选择、全球直连、全球拦截和漏网之鱼；包含国内外基础分流、广告与应用广告拦截。",
		Strategy:    "由你手动选择节点，不创建自动选择、故障转移或负载均衡组。",
		Audience:    "适合固定使用少数节点，希望分组尽量简单的用户。",
	},
	{
		Key: "config/ACL4SSR_Mini_Fallback.ini", Name: "内置精简 · 故障转移",
		Description: "精简分流，增加不可用时自动切换的策略",
		Group:       "内置规则",
		Keywords:    "Mini Fallback 精简 自动测速 自动选择 故障转移 备用 切换 去广告",
		Tags:        []string{"精简分组", "自动选择", "故障转移"},
		Coverage:    "沿用精简方案的国内外分流和广告拦截；Telegram 与国外媒体统一进入节点选择。",
		Strategy:    "可手动选择、按延迟自动选择，或启用故障转移，按节点顺序使用可用节点。",
		Audience:    "适合需要备用节点自动接替，又不需要细分应用和地区的用户。",
	},
	{
		Key: "config/ACL4SSR_Mini_MultiMode.ini", Name: "内置精简 · 多模式",
		Description: "精简分流，可选自动选择、故障转移和负载均衡",
		Group:       "内置规则",
		Keywords:    "Mini MultiMode 精简 多模式 自动测速 自动选择 故障转移 负载均衡 去广告",
		Tags:        []string{"自动选择", "故障转移", "负载均衡"},
		Coverage:    "保留精简方案的基础分流与广告拦截，不增加应用或地区分组。",
		Strategy:    "在客户端选择自动选择、故障转移或负载均衡；负载均衡将不同连接分配到多个节点，并非叠加单个连接的速度。",
		Audience:    "适合想尝试多种节点策略，但仍希望保持少量分组的用户。",
	},
	{
		Key: "config/ACL4SSR_BackCN.ini", Name: "内置回国",
		Description: "国内服务走回国节点，海外服务默认直连",
		Group:       "内置规则",
		Keywords:    "BackCN 回国 中国 海外 国内 手动选择 去广告",
		Tags:        []string{"回国分流", "手动选择", "广告拦截"},
		Coverage:    "国内域名、中国 IP 与中国公司 IP 进入“中国代理”；Telegram、国外媒体等默认直连，包含广告拦截与应用净化。",
		Strategy:    "手动为“中国代理”选择可用的回国节点，不包含自动测速组。",
		Audience:    "适合身在海外、需要通过回国节点访问国内服务的用户。",
	},
}

// Presets 返回全部方案（副本）。
func Presets() []Preset {
	out := make([]Preset, len(presets))
	copy(out, presets)
	return out
}

// DefaultPreset 返回默认方案（内置精简）。
func DefaultPreset() Preset {
	for _, p := range presets {
		if p.Default {
			return p
		}
	}
	return presets[0]
}

// ResolvePreset 按 key / 文件名 / 名称查找方案。
func ResolvePreset(s string) (Preset, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return DefaultPreset(), true
	}
	lower := strings.ToLower(s)
	base := lower
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	for _, p := range presets {
		if strings.ToLower(p.Key) == lower || strings.ToLower(p.Name) == s {
			return p, true
		}
	}
	for _, p := range presets {
		pb := strings.ToLower(p.Key)
		if i := strings.LastIndexAny(pb, "/\\"); i >= 0 {
			pb = pb[i+1:]
		}
		if pb == base {
			return p, true
		}
	}
	return Preset{}, false
}

// PresetByFile 按 INI 文件名反查方案元数据（用于自定义上传后的展示）。
func PresetByFile(file string) (Preset, bool) {
	return ResolvePreset(file)
}
