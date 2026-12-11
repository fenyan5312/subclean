package emit

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"subclean/internal/model"
	"subclean/internal/rules"
)

// sing-box 输出（1.11+ schema）。

// sbProviderThreshold 超过该条数的规则集改用远程 rule_set，避免几 MB 的 JSON。
const sbProviderThreshold = 5000

type sbTLS struct {
	Enabled    bool         `json:"enabled"`
	ServerName string       `json:"server_name,omitempty"`
	Insecure   bool         `json:"insecure,omitempty"`
	ALPN       []string     `json:"alpn,omitempty"`
	UTLS       *sbUTLS      `json:"utls,omitempty"`
	Reality    *sbReality   `json:"reality,omitempty"`
}

type sbUTLS struct {
	Enabled     bool   `json:"enabled"`
	Fingerprint string `json:"fingerprint,omitempty"`
}

type sbReality struct {
	Enabled   bool   `json:"enabled"`
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
}

type sbTransport struct {
	Type        string            `json:"type"`
	Path        string            `json:"path,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ServiceName string            `json:"service_name,omitempty"`
	Host        []string          `json:"host,omitempty"`
}

type sbObfs struct {
	Type     string `json:"type"`
	Password string `json:"password,omitempty"`
}

func sbTLSOf(n model.Node, opt Options) *sbTLS {
	if !n.TLS && !n.Reality {
		return nil
	}
	t := &sbTLS{Enabled: true, ServerName: n.SNI, Insecure: n.Insecure || opt.SkipCertCheck, ALPN: n.ALPN}
	if n.Fingerprint != "" {
		t.UTLS = &sbUTLS{Enabled: true, Fingerprint: n.Fingerprint}
	}
	if n.Reality {
		t.Reality = &sbReality{Enabled: true, PublicKey: n.PublicKey, ShortID: n.ShortID}
		if t.UTLS == nil {
			t.UTLS = &sbUTLS{Enabled: true, Fingerprint: orDefault(n.Fingerprint, "chrome")}
		}
	}
	return t
}

func sbTransportOf(n model.Node) *sbTransport {
	switch n.Network {
	case "ws":
		tr := &sbTransport{Type: "ws", Path: orDefault(n.Path, "/")}
		if n.Host != "" {
			tr.Headers = map[string]string{"Host": n.Host}
		}
		return tr
	case "grpc":
		return &sbTransport{Type: "grpc", ServiceName: strings.TrimPrefix(n.Path, "/")}
	case "h2", "http":
		tr := &sbTransport{Type: "http", Path: orDefault(n.Path, "/")}
		if n.Host != "" {
			tr.Host = []string{n.Host}
		}
		return tr
	}
	return nil
}

func sbOutbound(n model.Node, opt Options) (map[string]any, bool) {
	o := map[string]any{
		"tag":         n.Name,
		"server":      n.Server,
		"server_port": n.Port,
	}
	switch n.Type {
	case model.TypeSS:
		o["type"] = "shadowsocks"
		o["method"] = n.Cipher
		o["password"] = n.Password
		if n.Plugin != "" {
			plugin := normalizeSSPlugin(n.Plugin)
			o["plugin"] = plugin
			if n.PluginOpts != "" {
				o["plugin_opts"] = n.PluginOpts
			}
		}
	case model.TypeSSR:
		// sing-box 自 1.6 起移除 SSR 出站
		return nil, false
	case model.TypeVMess:
		o["type"] = "vmess"
		o["uuid"] = n.UUID
		o["security"] = orDefault(n.Security, "auto")
		if n.AlterID > 0 {
			o["alter_id"] = n.AlterID
		}
	case model.TypeVLESS:
		o["type"] = "vless"
		o["uuid"] = n.UUID
		if n.Flow != "" {
			o["flow"] = n.Flow
		}
	case model.TypeTrojan:
		o["type"] = "trojan"
		o["password"] = n.Password
	case model.TypeHysteria2:
		o["type"] = "hysteria2"
		o["password"] = n.Password
		if n.Obfs != "" {
			o["obfs"] = &sbObfs{Type: n.Obfs, Password: n.ObfsPassword}
		}
		if n.UpMbps > 0 {
			o["up_mbps"] = n.UpMbps
		}
		if n.DownMbps > 0 {
			o["down_mbps"] = n.DownMbps
		}
	case model.TypeTUIC:
		o["type"] = "tuic"
		o["uuid"] = n.UUID
		o["password"] = n.Password
		if n.CongestionControl != "" {
			o["congestion_control"] = n.CongestionControl
		}
		if n.UDPRelayMode != "" {
			o["udp_relay_mode"] = n.UDPRelayMode
		}
	case model.TypeSocks5:
		o["type"] = "socks"
		o["version"] = "5"
		if n.Username != "" {
			o["username"] = n.Username
		}
		if n.Password != "" {
			o["password"] = n.Password
		}
	case model.TypeHTTP:
		o["type"] = "http"
		if n.Username != "" {
			o["username"] = n.Username
		}
		if n.Password != "" {
			o["password"] = n.Password
		}
	default:
		return nil, false
	}
	if tr := sbTransportOf(n); tr != nil {
		o["transport"] = tr
	}
	if tls := sbTLSOf(n, opt); tls != nil {
		o["tls"] = tls
	}
	return o, true
}

// sbRule 是 route.rules 的一条（同类型载荷合并以压缩体积）。
type sbRule struct {
	Outbound      string   `json:"outbound,omitempty"`
	RuleSet       string   `json:"rule_set,omitempty"`
	Domain        []string `json:"domain,omitempty"`
	DomainSuffix  []string `json:"domain_suffix,omitempty"`
	DomainKeyword []string `json:"domain_keyword,omitempty"`
	DomainRegex   []string `json:"domain_regex,omitempty"`
	IPCIDR        []string `json:"ip_cidr,omitempty"`
	SourceIPCIDR  []string `json:"source_ip_cidr,omitempty"`
	Port          []int    `json:"port,omitempty"`
	ProcessName   []string `json:"process_name,omitempty"`
}

type sbRuleSet struct {
	Type   string `json:"type"`
	Tag    string `json:"tag"`
	Format string `json:"format"`
	URL    string `json:"url"`
}

type sbConfig struct {
	Log          map[string]any  `json:"log"`
	DNS          map[string]any  `json:"dns"`
	Inbounds     []map[string]any `json:"inbounds"`
	Outbounds    []any           `json:"outbounds"`
	Route        map[string]any  `json:"route"`
	Experimental map[string]any  `json:"experimental"`
}

func renderSingbox(nodes []model.Node, plan *rules.Plan, opt Options) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, ErrNoNode
	}

	outbounds := make([]any, 0, len(nodes)+8)
	proxyTags := make([]string, 0, len(nodes))
	seenTag := map[string]bool{}
	for _, n := range nodes {
		o, ok := sbOutbound(n, opt)
		if !ok {
			continue
		}
		tag := n.Name
		for i := 2; seenTag[tag]; i++ {
			tag = n.Name + " " + strconv.Itoa(i)
		}
		seenTag[tag] = true
		o["tag"] = tag
		proxyTags = append(proxyTags, tag)
		outbounds = append(outbounds, o)
	}
	if len(proxyTags) == 0 {
		return nil, ErrNoNode
	}

	var groups []resolvedGroup
	if plan != nil && len(plan.Groups) > 0 && opt.Groups {
		groups = resolveGroups(plan.Groups, nodes)
		// 组内成员若因协议不支持被剔除，从成员表里同步移除
		valid := map[string]bool{}
		for _, t := range proxyTags {
			valid[t] = true
		}
		groupIdx := map[string]resolvedGroup{}
		for _, g := range groups {
			groupIdx[g.Name] = g
		}
		groupNames := map[string]bool{}
		for _, g := range groups {
			groupNames[g.Name] = true
		}
		for i := range groups {
			members := make([]string, 0, len(groups[i].Members))
			seen := map[string]bool{}
			for _, m := range groups[i].Members {
				if seen[m] {
					continue
				}
				seen[m] = true
				switch {
				case valid[m], groupNames[m]:
					members = append(members, m)
				case isDirective(m):
					members = append(members, "direct")
				}
			}
			if len(members) == 0 {
				members = append(members, proxyTags...)
			}
			groups[i].Members = members
		}
	}

	// 组 outbound
	for _, g := range groups {
		tag := g.Name
		switch g.Type {
		case "url-test", "fallback":
			o := map[string]any{
				"type": "urltest", "tag": tag,
				"outbounds": g.Members,
				"url":       orDefault(g.URL, "http://www.gstatic.com/generate_204"),
				"interval":  "5m",
			}
			if g.Tolerance > 0 {
				o["tolerance"] = g.Tolerance
			}
			outbounds = append(outbounds, o)
		default:
			def := ""
			if len(g.Members) > 0 {
				def = g.Members[0]
			}
			o := map[string]any{
				"type": "selector", "tag": tag, "outbounds": g.Members,
			}
			if def != "" {
				o["default"] = def
			}
			outbounds = append(outbounds, o)
		}
	}

	outbounds = append(outbounds,
		map[string]any{"type": "direct", "tag": "direct"},
		map[string]any{"type": "block", "tag": "block"},
	)

	route := map[string]any{
		"auto_detect_interface": true,
		"final":                 "direct",
	}
	var routeRules []any
	var ruleSets []sbRuleSet

	if plan != nil && len(plan.Rules) > 0 && opt.Groups {
		groupNames := map[string]bool{}
		for _, g := range plan.Groups {
			groupNames[g.Name] = true
		}
		target := func(g string) string {
			if groupNames[g] {
				return g
			}
			if isDirective(g) {
				if strings.EqualFold(g, "DIRECT") {
					return "direct"
				}
				return "block"
			}
			return "direct"
		}

		// 统计每个来源的规则数，超过阈值转成 remote rule_set
		counts := map[string]int{}
		for _, r := range plan.Rules {
			if r.Source != "" && strings.HasPrefix(r.Source, "http") {
				counts[r.Source]++
			}
		}
		remoteSets := map[string]string{} // source -> tag
		for src, c := range counts {
			if c > sbProviderThreshold && opt.RulesBaseURL != "" {
				tag := "rs-" + shortHash(src)
				remoteSets[src] = tag
				ruleSets = append(ruleSets, sbRuleSet{
					Type: "remote", Tag: tag, Format: "source",
					URL: strings.TrimRight(opt.RulesBaseURL, "/") + "/rules/source?src=" + url.QueryEscape(src),
				})
			}
		}

		geoipSets := map[string]string{}
		needGeo := func(code string) string {
			code = strings.ToLower(strings.TrimSpace(code))
			if code == "" || code == "lan" {
				return ""
			}
			if tag, ok := geoipSets[code]; ok {
				return tag
			}
			tag := "geoip-" + code
			geoipSets[code] = tag
			ruleSets = append(ruleSets, sbRuleSet{
				Type: "remote", Tag: tag, Format: "binary",
				URL: fmt.Sprintf("https://raw.githubusercontent.com/SagerNet/sing-geoip/rule-set/geoip-%s.srs", code),
			})
			return tag
		}

		// 合并连续的同 outbound 同类型规则
		var last *sbRule
		var lastKey string
		flush := func() {
			if last != nil {
				routeRules = append(routeRules, last)
				last = nil
			}
		}
		for _, r := range plan.Rules {
			out := target(r.Group)
			if r.Type == "MATCH" {
				flush()
				route["final"] = out
				continue
			}
			if tag, ok := remoteSets[r.Source]; ok {
				flush()
				routeRules = append(routeRules, map[string]any{"rule_set": tag, "outbound": out})
				continue
			}
			if r.Type == "GEOIP" {
				flush()
				if strings.EqualFold(r.Payload, "LAN") {
					routeRules = append(routeRules, map[string]any{
						"ip_cidr": []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"},
						"outbound": out,
					})
					continue
				}
				if tag := needGeo(r.Payload); tag != "" {
					routeRules = append(routeRules, map[string]any{"rule_set": tag, "outbound": out})
				}
				continue
			}

			typ := r.Type
			if typ == "IP-CIDR" || typ == "IP-CIDR6" {
				typ = "IP"
			}
			key := out + "|" + typ
			if last == nil || key != lastKey {
				flush()
				last = &sbRule{Outbound: out}
				lastKey = key
			}
			switch r.Type {
			case "DOMAIN":
				last.Domain = append(last.Domain, r.Payload)
			case "DOMAIN-SUFFIX":
				last.DomainSuffix = append(last.DomainSuffix, r.Payload)
			case "DOMAIN-KEYWORD":
				last.DomainKeyword = append(last.DomainKeyword, r.Payload)
			case "DOMAIN-REGEX":
				last.DomainRegex = append(last.DomainRegex, r.Payload)
			case "IP-CIDR", "IP-CIDR6":
				last.IPCIDR = append(last.IPCIDR, r.Payload)
			case "SRC-IP-CIDR":
				last.SourceIPCIDR = append(last.SourceIPCIDR, r.Payload)
			case "DST-PORT":
				if p, err := strconv.Atoi(r.Payload); err == nil {
					last.Port = append(last.Port, p)
				}
			case "PROCESS-NAME":
				last.ProcessName = append(last.ProcessName, r.Payload)
			}
		}
		flush()
	}

	if len(ruleSets) > 0 {
		sort.SliceStable(ruleSets, func(i, j int) bool { return ruleSets[i].Tag < ruleSets[j].Tag })
		route["rule_set"] = ruleSets
	}
	route["rules"] = routeRules

	cfg := sbConfig{
		Log:  map[string]any{"level": "info", "timestamp": true},
		DNS:  map[string]any{"servers": []any{map[string]any{"tag": "dns_direct", "address": "223.5.5.5", "detour": "direct"}}, "final": "dns_direct", "independent_cache": true},
		Inbounds: []map[string]any{
			{"type": "mixed", "tag": "mixed-in", "listen": "127.0.0.1", "listen_port": 2080},
		},
		Outbounds: outbounds,
		Route:     route,
		Experimental: map[string]any{
			"cache_file": map[string]any{"enabled": true},
		},
	}

	body, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("sing-box 序列化失败: %w", err)
	}
	// 自检
	var probe map[string]any
	if err := json.Unmarshal(body, &probe); err != nil {
		return nil, fmt.Errorf("sing-box 自检失败: %w", err)
	}
	return body, nil
}

func shortHash(s string) string {
	const hexdigits = "0123456789abcdef"
	// FNV-1a 32bit
	var h uint32 = 2166136261
	for i := 0; i < len(s); i++ {
		h ^= uint32(s[i])
		h *= 16777619
	}
	out := make([]byte, 0, 8)
	for i := 0; i < 8; i++ {
		out = append(out, hexdigits[h&0xf])
		h >>= 4
	}
	return string(out)
}

var _ = sbRuleSet{}
