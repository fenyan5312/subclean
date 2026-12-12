// Package emit 把节点与规则方案渲染成各客户端配置。
package emit

import (
	"fmt"
	"strings"

	"subclean/internal/model"
	"subclean/internal/policy"
	"subclean/internal/rules"
)

// Target 描述一个输出格式。
type Target struct {
	Key          string `json:"key"`
	Label        string `json:"label"`
	Group        string `json:"group"`
	Description  string `json:"description"`
	Keywords     string `json:"keywords,omitempty"`
	ContentType  string `json:"content_type"`
	Ext          string `json:"ext"`
	ImportLabel  string `json:"import_label,omitempty"`
	ImportPrefix string `json:"import_prefix,omitempty"`
	ConfigOnly   bool   `json:"config_only"` // 只有完整配置格式才支持分流
}

// Targets 是全部可选输出格式（顺序即前端展示顺序）。
var Targets = []Target{
	{
		Key: "clash-verge", Label: "Clash Verge Rev", Group: "一键导入客户端",
		Description: "Windows / macOS / Linux · 自动生成 Clash / Mihomo 配置",
		Keywords:    "clash meta mihomo verge yaml",
		ContentType: "text/yaml; charset=utf-8", Ext: ".yaml",
		ImportLabel: "Clash Verge Rev", ImportPrefix: "clash-verge://install-config?url=", ConfigOnly: true,
	},
	{
		Key: "stash", Label: "Stash", Group: "一键导入客户端",
		Description: "iOS / macOS · 自动生成 Clash 格式配置",
		Keywords:    "stash ios mac clash yaml",
		ContentType: "text/yaml; charset=utf-8", Ext: ".yaml",
		ImportLabel: "Stash", ImportPrefix: "stash://install-config?url=", ConfigOnly: true,
	},
	{
		Key: "mixed", Label: "小火箭（Shadowrocket）", Group: "一键导入客户端",
		Description: "用于订阅 VLESS、Hysteria2、TUIC、SS、SSR、VMess 和 Trojan 节点",
		Keywords:    "shadowrocket 小火箭 mixed vless reality hysteria2 hy2 tuic udp",
		ContentType: "text/plain; charset=utf-8", Ext: ".txt",
		ImportLabel: "小火箭", ImportPrefix: "shadowrocket://add/",
	},
	{
		Key: "clash", Label: "Clash / Mihomo 配置", Group: "常用客户端",
		Description: "适用于 Clash Verge、ClashX Meta 等 Clash / Mihomo 内核",
		Keywords:    "clash mihomo yaml meta 配置",
		ContentType: "text/yaml; charset=utf-8", Ext: ".yaml", ConfigOnly: true,
	},
	{
		Key: "singbox", Label: "sing-box 配置", Group: "常用客户端",
		Description: "适用于 sing-box 1.11+ 全平台客户端",
		Keywords:    "sing-box singbox sfa sfi json",
		ContentType: "application/json; charset=utf-8", Ext: ".json", ConfigOnly: true,
	},
	{
		Key: "surge", Label: "Surge", Group: "常用客户端",
		Description: "Surge 4 / 5 for iOS 与 macOS",
		Keywords:    "surge ios mac",
		ContentType: "text/plain; charset=utf-8", Ext: ".conf", ConfigOnly: true,
	},
	{
		Key: "quanx", Label: "Quantumult X", Group: "常用客户端",
		Description: "Quantumult X 配置文件",
		Keywords:    "quantumult quanx qx",
		ContentType: "text/plain; charset=utf-8", Ext: ".conf", ConfigOnly: true,
	},
	{
		Key: "loon", Label: "Loon", Group: "常用客户端",
		Description: "Loon 配置文件",
		Keywords:    "loon",
		ContentType: "text/plain; charset=utf-8", Ext: ".conf", ConfigOnly: true,
	},
	{
		Key: "surfboard", Label: "Surfboard", Group: "常用客户端",
		Description: "Android Surfboard 配置",
		Keywords:    "surfboard surfboard-android",
		ContentType: "text/plain; charset=utf-8", Ext: ".conf", ConfigOnly: true,
	},
	{
		Key: "v2ray", Label: "V2Ray / 通用节点", Group: "仅节点",
		Description: "base64 节点订阅，兼容 v2rayN、NekoBox 等",
		Keywords:    "v2ray v2rayn vmess base64 节点",
		ContentType: "text/plain; charset=utf-8", Ext: ".txt",
	},
	{
		Key: "ss", Label: "SS 节点", Group: "仅节点",
		Description: "仅输出 Shadowsocks 节点",
		Keywords:    "ss shadowsocks 节点",
		ContentType: "text/plain; charset=utf-8", Ext: ".txt",
	},
	{
		Key: "ssr", Label: "SSR 节点", Group: "仅节点",
		Description: "仅输出 ShadowsocksR 节点",
		Keywords:    "ssr shadowsocksr 节点",
		ContentType: "text/plain; charset=utf-8", Ext: ".txt",
	},
	{
		Key: "trojan", Label: "Trojan 节点", Group: "仅节点",
		Description: "仅输出 Trojan 节点",
		Keywords:    "trojan 节点",
		ContentType: "text/plain; charset=utf-8", Ext: ".txt",
	},
}

// NormalizeTarget 把别名归一到规范 key。
func NormalizeTarget(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "clash", "clashr", "mihomo", "clash-verge", "clash.meta":
		return "clash", true
	case "stash":
		return "clash", true
	case "singbox", "sing-box", "sfa", "sfi", "sfm":
		return "singbox", true
	case "surge", "surge4", "surge5":
		return "surge", true
	case "quanx", "quantumultx", "quantumult", "quan":
		return "quanx", true
	case "loon":
		return "loon", true
	case "surfboard":
		return "surfboard", true
	case "mixed", "v2ray", "vmess", "ss", "ssr", "trojan":
		// v2ray 与 mixed 语义一致（都是 base64 节点集），但过滤范围不同
		return strings.ToLower(strings.TrimSpace(s)), true
	}
	return "", false
}

// Options 是渲染开关。
type Options struct {
	Target        string
	Emoji         bool
	UDP           bool
	TFO           bool
	Sort          bool
	AppendType    bool
	SkipCertCheck bool
	FilterInvalid bool
	Expand        bool
	List          bool
	Insert        bool
	NewName       bool
	Filename      string
	Version       string
	ManagedURL    string
	RulesBaseURL  string
	Groups        bool   // 是否装配分组（仅完整配置格式）
	Healthcheck   string // 测速地址；空表示用策略层默认值

	Hardening     Hardening
	ServiceConfig policy.Config
	Services      policy.Result // 由 Render 填充
}

// probeURL 返回本次渲染使用的测速地址：显式参数 > 方案里第一个非空组地址 > 内置默认。
func probeURL(opt Options, plan *rules.Plan) string {
	if v := strings.TrimSpace(opt.Healthcheck); v != "" {
		return v
	}
	if plan != nil {
		for _, g := range plan.Groups {
			if v := strings.TrimSpace(g.URL); v != "" {
				return v
			}
		}
	}
	return "http://www.gstatic.com/generate_204"
}

// Hardening 控制安全与一致性相关的配置项。
type Hardening struct {
	DNS         bool // DNS 防泄露（DoH-IP + respect-rules + proxy-server-nameserver）
	FakeIP      bool // fake-ip 防污染
	NoIPv6      bool // 禁用 IPv6
	Sniff       bool // 流量嗅探
	NTPDirect   bool // NTP 直连
	Fingerprint bool // TLS 指纹伪装
	AILock      bool // 出口锁定（store-selected）
}

// DefaultHardening 是推荐默认值：前六项开，出口锁定按需。
func DefaultHardening() Hardening {
	return Hardening{DNS: true, FakeIP: true, NoIPv6: true, Sniff: true, NTPDirect: true, Fingerprint: true}
}

// Result 是渲染结果。
type Result struct {
	Body        []byte
	ContentType string
	Ext         string
	Warnings    []string
}

var unsupportedByTarget = map[string]map[string]bool{
	"clash": set(), "singbox": set(model.TypeSSR),
	"surge": set(model.TypeVLESS, model.TypeTUIC, model.TypeSSR),
	"quanx": set(model.TypeVLESS, model.TypeHysteria2, model.TypeTUIC),
	"loon":  set(model.TypeTUIC),
	"plain": set(),
}

func set(items ...string) map[string]bool {
	m := make(map[string]bool, len(items))
	for _, it := range items {
		m[it] = true
	}
	return m
}

// FilterFor 剔除目标客户端不支持的协议。
func FilterFor(target string, nodes []model.Node) ([]model.Node, int) {
	key := target
	switch target {
	case "clash-verge", "clash", "stash":
		key = "clash"
	case "singbox":
		key = "singbox"
	case "surge", "surfboard":
		key = "surge"
	case "quanx":
		key = "quanx"
	case "loon":
		key = "loon"
	default:
		key = "plain"
	}
	bad, ok := unsupportedByTarget[key]
	if !ok || len(bad) == 0 {
		return nodes, 0
	}
	out := make([]model.Node, 0, len(nodes))
	dropped := 0
	for _, n := range nodes {
		if bad[n.Type] {
			dropped++
			continue
		}
		out = append(out, n)
	}
	return out, dropped
}

// Render 按 target 渲染。
func Render(target string, nodes []model.Node, plan *rules.Plan, opt Options) (Result, error) {
	canonical, ok := NormalizeTarget(target)
	if !ok {
		return Result{}, fmt.Errorf("不支持的客户端格式：%s", target)
	}
	nodes, droppedUnsupported := FilterFor(target, nodes)
	opt.Target = target

	res := Result{Warnings: []string{}}
	if droppedUnsupported > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("已剔除 %d 个当前客户端不支持的节点", droppedUnsupported))
	}
	if opt.Groups {
		if opt.ServiceConfig.Healthcheck == "" {
			opt.ServiceConfig.Healthcheck = opt.Healthcheck
		}
		opt.Services = policy.Build(nodes, opt.ServiceConfig)
		opt.Services = policy.Build(nodes, opt.ServiceConfig)
		res.Warnings = append(res.Warnings, opt.Services.Warnings...)
	}

	var body []byte
	var err error
	switch canonical {
	case "clash":
		body, err = renderClash(nodes, plan, opt)
		res.ContentType, res.Ext = "text/yaml; charset=utf-8", ".yaml"
	case "singbox":
		body, err = renderSingbox(nodes, plan, opt)
		res.ContentType, res.Ext = "application/json; charset=utf-8", ".json"
	case "surge":
		body, err = renderSurge(nodes, plan, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".conf"
	case "surfboard":
		body, err = renderSurfboard(nodes, plan, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".conf"
	case "quanx":
		body, err = renderQuanX(nodes, plan, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".conf"
	case "loon":
		body, err = renderLoon(nodes, plan, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".conf"
	case "mixed":
		body, err = renderPlain(nodes, plainAll, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".txt"
	case "v2ray", "vmess":
		body, err = renderPlain(filterTypes(nodes, model.TypeVMess, model.TypeVLESS), plainV2Ray, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".txt"
	case "ss":
		body, err = renderPlain(filterTypes(nodes, model.TypeSS), plainSS, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".txt"
	case "ssr":
		body, err = renderPlain(filterTypes(nodes, model.TypeSSR), plainSSR, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".txt"
	case "trojan":
		body, err = renderPlain(filterTypes(nodes, model.TypeTrojan), plainTrojan, opt)
		res.ContentType, res.Ext = "text/plain; charset=utf-8", ".txt"
	default:
		return Result{}, fmt.Errorf("不支持的客户端格式：%s", target)
	}
	if err != nil {
		return res, err
	}
	res.Body = body
	return res, nil
}

func filterTypes(nodes []model.Node, types ...string) []model.Node {
	allow := set(types...)
	out := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		if allow[n.Type] {
			out = append(out, n)
		}
	}
	return out
}
