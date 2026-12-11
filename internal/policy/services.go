// Package policy 把「服务 → 出口地区」的策略翻译成代理组与分流规则。
//
// 设计目标：AI / 社媒 / 电商按服务独立分流，出口锁定在服务支持的地区内，
// 同地区内自动切换，跨地区只在当前地区全部不可用时按优先级退化。
package policy

import (
	"sort"
	"strings"

	"subclean/internal/region"
)

// 一级分类。
const (
	CategoryAI     = "AI"
	CategorySocial = "社媒"
	CategoryIM     = "即时通讯"
	CategoryShop   = "电商"
)

// CategoryOrder 是一级分类的展示顺序（也是控制台选项卡的顺序）。
var CategoryOrder = []string{CategoryAI, CategorySocial, CategoryIM, CategoryShop}

// Service 描述一个需要独立出口的服务。
type Service struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Emoji         string   `json:"emoji"`
	Category      string   `json:"category"`           // 一级分类
	SubCategory   string   `json:"sub_category"`       // 二级分类
	Regions       []string `json:"regions,omitempty"`  // 支持地区；空 = 不限
	Exclude       []string `json:"exclude,omitempty"`  // 明确排除的地区
	Priority      []string `json:"priority,omitempty"` // 默认优先级（地区代码）
	Domains       []string `json:"domains"`
	Keywords      []string `json:"keywords,omitempty"`
	Note          string   `json:"note,omitempty"`
	RegionSource  string   `json:"region_source,omitempty"`  // 禁选所依据的官方页面
	RegionChecked string   `json:"region_checked,omitempty"` // 核对日期
}

// Services 是内置服务清单。顺序即生成顺序（规则会按域名长度再排一次）。
var Services = []Service{
	// ---------- AI · 对话助手 ----------
	{
		ID: "claude", Name: "Claude", Emoji: "🤖", Category: CategoryAI, SubCategory: "对话助手",
		// 依据 Anthropic Supported Regions Policy（2026-12-12 核对）：
		// 台湾、日、新、美、韩等支持；香港、澳门、中国大陆、俄罗斯、白俄罗斯不支持。
		Exclude:       []string{"hk", "mo", "cn", "ru", "by"},
		Priority:      []string{"us", "jp", "sg", "gb", "ca", "au"},
		Domains:       []string{"claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"},
		Note:          "禁选依据：anthropic.com/supported-countries（台湾可用，香港/澳门不可用）",
		RegionSource:  "https://www.anthropic.com/supported-countries",
		RegionChecked: "2026-12-12",
	},
	{
		ID: "chatgpt", Name: "ChatGPT", Emoji: "💬", Category: CategoryAI, SubCategory: "对话助手",
		// 依据 OpenAI 官方支持国家/地区列表（2026-12-12 核对）：台湾支持，香港/澳门/中国大陆不支持。
		Exclude:       []string{"hk", "mo", "cn", "ru", "by"},
		Priority:      []string{"us", "jp", "sg", "gb", "ca", "au"},
		Domains:       []string{"chatgpt.com", "openai.com", "oaistatic.com", "oaiusercontent.com", "sora.com", "chat.com"},
		Note:          "禁选依据：OpenAI 官方 supported countries（台湾可用，香港/澳门不可用）",
		RegionSource:  "https://help.openai.com/en/articles/7947663-chatgpt-supported-countries",
		RegionChecked: "2026-12-12",
	},
	{
		ID: "gemini", Name: "Gemini", Emoji: "✨", Category: CategoryAI, SubCategory: "对话助手",
		// 依据 Gemini 官方「Where you can use the Gemini web app」（2026-12-12 核对）：
		// 港澳台均可用；中国大陆仅 Workspace；俄罗斯、白俄罗斯不在列表中。
		Exclude:       []string{"cn", "ru", "by"},
		Priority:      []string{"us", "jp", "sg", "gb", "ca", "au", "kr", "tw"},
		Domains:       []string{"gemini.google.com", "bard.google.com", "aistudio.google.com", "generativelanguage.googleapis.com", "ai.google.dev", "deepmind.com", "makersuite.google.com"},
		Note:          "禁选依据：Gemini 官方可用地区（港澳台可用；中国大陆仅 Workspace）",
		RegionSource:  "https://support.google.com/gemini/answer/13575153",
		RegionChecked: "2026-12-12",
	},
	{
		ID: "perplexity", Name: "Perplexity", Emoji: "🔎", Category: CategoryAI, SubCategory: "对话助手",
		Priority: []string{"us", "jp", "sg", "gb", "ca"},
		Domains:  []string{"perplexity.ai", "pplx.ai"},
		Note:     "未取得官方地区清单，不做地区禁选",
	},
	// ---------- AI · 开发工具 ----------
	{
		ID: "copilot", Name: "GitHub Copilot", Emoji: "🧑‍💻", Category: CategoryAI, SubCategory: "开发工具",
		Priority: []string{"us", "jp", "sg", "gb", "ca", "de"},
		Domains:  []string{"githubcopilot.com", "api.githubcopilot.com", "copilot-proxy.githubusercontent.com"},
		Note:     "未取得官方地区清单，不做地区禁选",
	},

	// ---------- 社媒 · 短视频 ----------
	{
		ID: "tiktok", Name: "TikTok", Emoji: "🎵", Category: CategorySocial, SubCategory: "短视频",
		Priority: []string{"us", "jp", "sg", "gb", "tw"},
		Note:     "未取得官方地区清单，不做地区禁选",
		Domains:  []string{"tiktok.com", "tiktokcdn.com", "tiktokcdn-us.com", "tiktokv.com", "byteoversea.com", "ibytedtos.com"},
	},
	// ---------- 社媒 · 图片社交 ----------
	{
		ID: "instagram", Name: "Instagram", Emoji: "📷", Category: CategorySocial, SubCategory: "图片社交",
		Priority: []string{"us", "jp", "sg", "gb", "hk"},
		Domains:  []string{"instagram.com", "cdninstagram.com", "ig.me"},
	},
	// ---------- 社媒 · 微博客 ----------
	{
		ID: "x", Name: "X", Emoji: "🐦", Category: CategorySocial, SubCategory: "微博客",
		Priority: []string{"us", "jp", "sg", "gb", "hk", "tw"},
		Domains:  []string{"x.com", "twitter.com", "twimg.com", "t.co"},
	},
	// ---------- 社媒 · 社区论坛 ----------
	{
		ID: "facebook", Name: "Facebook", Emoji: "📘", Category: CategorySocial, SubCategory: "社区论坛",
		Priority: []string{"us", "jp", "sg", "gb", "hk"},
		Domains:  []string{"facebook.com", "fbcdn.net", "fb.com", "fbsbx.com", "messenger.com"},
	},
	{
		ID: "reddit", Name: "Reddit", Emoji: "👽", Category: CategorySocial, SubCategory: "社区论坛",
		Priority: []string{"us", "jp", "sg", "gb", "ca"},
		Domains:  []string{"reddit.com", "redd.it", "redditmedia.com", "redditstatic.com"},
	},
	// ---------- 即时通讯 ----------
	{
		ID: "telegram", Name: "Telegram", Emoji: "📲", Category: CategoryIM, SubCategory: "即时通讯",
		Priority: []string{"sg", "hk", "jp", "us"},
		Domains:  []string{"telegram.org", "telegram.me", "t.me", "tdesktop.com", "telesco.pe", "telegram-cdn.org"},
		Note:     "Telegram 走数据中心 IP，按延迟优先更合适；需要 IP 级分流时配合内置 Telegram 规则集",
	},
	{
		ID: "whatsapp", Name: "WhatsApp", Emoji: "🟢", Category: CategoryIM, SubCategory: "即时通讯",
		Priority: []string{"us", "sg", "hk", "jp", "gb"},
		Domains:  []string{"whatsapp.com", "whatsapp.net", "wa.me", "whatsappstatic.net"},
	},

	// ---------- 电商 · 跨境平台 ----------
	{
		ID: "amazon", Name: "Amazon", Emoji: "📦", Category: CategoryShop, SubCategory: "跨境平台",
		Priority: []string{"us", "jp", "de", "gb", "sg"},
		Note:     "未取得官方地区清单，不做地区禁选",
		Domains: []string{
			"amazon.com", "amazon.co.uk", "amazon.de", "amazon.co.jp", "amazon.fr", "amazon.it",
			"amazon.es", "amazon.ca", "amazon.com.au", "amazon.in", "amazon.com.br", "amazon.com.mx",
			"amazon.sg", "amazon.ae", "amazon.nl", "amazon.se", "amazon.pl", "amazon.com.tr",
			"media-amazon.com", "ssl-images-amazon.com",
		},
	},
	{
		ID: "ebay", Name: "eBay", Emoji: "🏷️", Category: CategoryShop, SubCategory: "跨境平台",
		Priority: []string{"us", "gb", "de", "jp", "au"},
		Domains:  []string{"ebay.com", "ebay.co.uk", "ebay.de", "ebay.fr", "ebay.it", "ebay.es", "ebay.ca", "ebay.com.au", "ebayimg.com", "ebaystatic.com", "ebaydesc.com"},
	},
	{
		ID: "aliexpress", Name: "AliExpress", Emoji: "🛒", Category: CategoryShop, SubCategory: "跨境平台",
		Priority: []string{"us", "br", "ru", "es", "fr", "pl"},
		Domains:  []string{"aliexpress.com", "aliexpress.us", "aliexpress.ru"},
	},
	{
		ID: "temu", Name: "Temu", Emoji: "🧺", Category: CategoryShop, SubCategory: "跨境平台",
		Priority: []string{"us", "gb", "de", "fr", "jp", "ca", "au"},
		Domains:  []string{"temu.com"},
	},
	{
		ID: "ozon", Name: "Ozon", Emoji: "🇷🇺", Category: CategoryShop, SubCategory: "跨境平台",
		Priority: []string{"ru", "kz", "by"},
		Domains:  []string{"ozon.ru", "ozon.by", "ozon.kz", "ozonusercontent.com"},
		Note:     "未取得官方地区清单，不做地区禁选；默认优先俄语区节点",
	},
	{
		ID: "shopee", Name: "Shopee", Emoji: "🧡", Category: CategoryShop, SubCategory: "跨境平台",
		Priority: []string{"sg", "my", "th", "id", "ph", "vn", "tw"},
		Note:     "未取得官方地区清单，不做地区禁选",
		Domains:  []string{"shopee.sg", "shopee.my", "shopee.co.id", "shopee.co.th", "shopee.ph", "shopee.vn", "shopee.tw", "shopee.com.br", "shopee.com.mx", "shopee.com", "susercontent.com"},
	},
	// ---------- 电商 · 内容电商 ----------
	{
		ID: "tiktokshop", Name: "TikTok Shop", Emoji: "🛍️", Category: CategoryShop, SubCategory: "内容电商",
		Priority: []string{"us", "gb", "sg", "my", "th", "id", "jp"},
		Domains:  []string{"shop.tiktok.com", "tiktokglobalshop.com", "tiktokshop.com", "seller.tiktokglobalshop.com"},
		Note:     "未取得官方地区清单，不做地区禁选；默认优先美/英/东南亚节点",
	},
	// ---------- 电商 · 独立站 ----------
	{
		ID: "shopify", Name: "Shopify", Emoji: "🛍", Category: CategoryShop, SubCategory: "独立站",
		Priority: []string{"us", "sg", "gb", "ca", "au"},
		Domains:  []string{"myshopify.com", "shopify.com", "shopifycdn.com", "shopifyapps.com"},
	},
	// ---------- 电商 · 支付 ----------
	{
		ID: "paypal", Name: "PayPal", Emoji: "💳", Category: CategoryShop, SubCategory: "支付",
		Priority: []string{"us", "sg", "hk", "gb", "jp"},
		Domains:  []string{"paypal.com", "paypalobjects.com", "paypal.me"},
	},
}

// DefaultEnabled 默认启用全部服务（顺序与服务清单一致）。
var DefaultEnabled = func() []string {
	out := make([]string, 0, len(Services))
	for _, s := range Services {
		out = append(out, s.ID)
	}
	return out
}()

// ByID 查找服务。
func ByID(id string) (Service, bool) {
	for _, s := range Services {
		if s.ID == id {
			return s, true
		}
	}
	return Service{}, false
}

// SupportsRegion 判断服务是否允许某个地区。
func (s Service) SupportsRegion(code string) bool {
	code = strings.ToLower(strings.TrimSpace(code))
	if code == "" {
		return false
	}
	for _, e := range s.Exclude {
		if strings.EqualFold(e, code) {
			return false
		}
	}
	if len(s.Regions) == 0 {
		return true
	}
	for _, r := range s.Regions {
		if strings.EqualFold(r, code) {
			return true
		}
	}
	return false
}

// SupportedRegions 返回该服务允许的地区（按地区表顺序）。
func (s Service) SupportedRegions() []string {
	out := make([]string, 0, len(region.All))
	for _, r := range region.All {
		if s.SupportsRegion(r.Code) {
			out = append(out, r.Code)
		}
	}
	return out
}

// Categories 返回按一级 → 二级分组后的服务 id。
type SubCategory struct {
	Name     string   `json:"name"`
	Services []string `json:"services"`
}

type Category struct {
	Name string        `json:"name"`
	Subs []SubCategory `json:"subs"`
}

// Grouped 返回分类结构（只含有服务的子类）。
func Grouped() []Category {
	out := make([]Category, 0, len(CategoryOrder))
	for _, cat := range CategoryOrder {
		c := Category{Name: cat}
		subIdx := map[string]int{}
		for _, s := range Services {
			if s.Category != cat {
				continue
			}
			idx, ok := subIdx[s.SubCategory]
			if !ok {
				subIdx[s.SubCategory] = len(c.Subs)
				c.Subs = append(c.Subs, SubCategory{Name: s.SubCategory})
				idx = len(c.Subs) - 1
			}
			c.Subs[idx].Services = append(c.Subs[idx].Services, s.ID)
		}
		if len(c.Subs) > 0 {
			out = append(out, c)
		}
	}
	return out
}

// SortRulesBySpecificity 让更长的域名规则排在前面（shop.tiktok.com 先于 tiktok.com）。
func SortRulesBySpecificity(rules []Rule) {
	sort.SliceStable(rules, func(i, j int) bool {
		return len(rules[i].Payload) > len(rules[j].Payload)
	})
}
