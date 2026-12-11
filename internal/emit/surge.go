package emit

import (
	"fmt"
	"strconv"
	"strings"

	"subclean/internal/model"
	"subclean/internal/policy"
	"subclean/internal/rules"
)

func surgeProxyLine(n model.Node, opt Options) string {
	parts := []string{}
	skipCert := n.Insecure || opt.SkipCertCheck
	switch n.Type {
	case model.TypeSS:
		parts = append(parts, "ss", n.Server, strconv.Itoa(n.Port),
			"encrypt-method="+n.Cipher, "password="+n.Password)
		if opt.UDP {
			parts = append(parts, "udp-relay=true")
		}
		if opt.TFO {
			parts = append(parts, "tfo=true")
		}
		if n.Plugin != "" {
			switch normalizeSSPlugin(n.Plugin) {
			case "obfs":
				opts := parsePluginOpts(n.PluginOpts)
				parts = append(parts, "obfs="+orDefault(opts["obfs"], "http"))
				if h := orDefault(opts["obfs-host"], opts["host"]); h != "" {
					parts = append(parts, "obfs-host="+h)
				}
			}
		}
	case model.TypeVMess:
		parts = append(parts, "vmess", n.Server, strconv.Itoa(n.Port),
			"username="+n.UUID, "encrypt-method="+orDefault(n.Security, "none"))
		if n.Network == "ws" {
			parts = append(parts, "ws=true", "ws-path="+orDefault(n.Path, "/"))
			if n.Host != "" {
				parts = append(parts, "ws-headers=Host:"+n.Host)
			}
		}
		if n.TLS {
			parts = append(parts, "tls=true", "sni="+n.SNI)
		}
	case model.TypeTrojan:
		parts = append(parts, "trojan", n.Server, strconv.Itoa(n.Port), "password="+n.Password)
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		if n.Network == "ws" {
			parts = append(parts, "ws=true", "ws-path="+orDefault(n.Path, "/"))
			if n.Host != "" {
				parts = append(parts, "ws-headers=Host:"+n.Host)
			}
		}
	case model.TypeHysteria2:
		parts = append(parts, "hysteria2", n.Server, strconv.Itoa(n.Port), "password="+n.Password)
		if n.SNI != "" {
			parts = append(parts, "sni="+n.SNI)
		}
		if n.DownMbps > 0 {
			parts = append(parts, "download-bandwidth="+strconv.Itoa(n.DownMbps))
		}
	case model.TypeSocks5:
		parts = append(parts, "socks5", n.Server, strconv.Itoa(n.Port))
		if n.Username != "" {
			parts = append(parts, n.Username, n.Password)
		}
	case model.TypeHTTP:
		parts = append(parts, "http", n.Server, strconv.Itoa(n.Port))
		if n.Username != "" {
			parts = append(parts, n.Username, n.Password)
		}
		if n.TLS {
			parts = append(parts, "tls=true")
		}
	default:
		return ""
	}
	if skipCert {
		parts = append(parts, "skip-cert-verify=true")
	}
	return " = " + strings.Join(parts, ", ")
}

func surgeRuleLine(r rules.Rule, group string) []string {
	typ := r.Type
	switch typ {
	case "MATCH":
		return []string{"FINAL," + group}
	case "DST-PORT":
		typ = "DEST-PORT"
	case "GEOIP":
		if strings.EqualFold(r.Payload, "LAN") {
			return []string{
				"IP-CIDR,127.0.0.0/8," + group,
				"IP-CIDR,10.0.0.0/8," + group,
				"IP-CIDR,172.16.0.0/12," + group,
				"IP-CIDR,192.168.0.0/16," + group,
			}
		}
	}
	line := typ + "," + r.Payload + "," + group
	if r.Extra == "no-resolve" {
		line += ",no-resolve"
	} else if (typ == "IP-CIDR" || typ == "IP-CIDR6") && r.Extra == "" {
		line += ",no-resolve"
	}
	return []string{line}
}

func policyGroupHead(g policy.Group) string {
	return groupHead(resolvedGroup{Group: rules.Group{Name: g.Name, Type: g.Type, URL: g.URL, Interval: g.Interval, Tolerance: g.Tolerance}, Members: g.Members})
}

func groupHead(g resolvedGroup) string {
	switch g.Type {
	case "url-test":
		return fmt.Sprintf(" = url-test, %s, url=%s, interval=%d", strings.Join(g.Members, ", "), orDefault(g.URL, "http://www.gstatic.com/generate_204"), maxInt(g.Interval, 60))
	case "fallback":
		return fmt.Sprintf(" = fallback, %s, url=%s, interval=%d", strings.Join(g.Members, ", "), orDefault(g.URL, "http://www.gstatic.com/generate_204"), maxInt(g.Interval, 60))
	case "load-balance":
		return " = load-balance, " + strings.Join(g.Members, ", ")
	default:
		return " = select, " + strings.Join(g.Members, ", ")
	}
}

func renderSurge(nodes []model.Node, plan *rules.Plan, opt Options) ([]byte, error) {
	return renderSurgeLike(nodes, plan, opt, false)
}

func renderSurfboard(nodes []model.Node, plan *rules.Plan, opt Options) ([]byte, error) {
	return renderSurgeLike(nodes, plan, opt, true)
}

func renderSurgeLike(nodes []model.Node, plan *rules.Plan, opt Options, surfboard bool) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, ErrNoNode
	}
	var b strings.Builder
	if !surfboard && opt.ManagedURL != "" {
		fmt.Fprintf(&b, "#!MANAGED-CONFIG %s interval=86400 strict=false\n", opt.ManagedURL)
	}
	fmt.Fprintf(&b, "# 订阅清洗台 subclean — 自动生成，节点数: %d\n\n", len(nodes))

	b.WriteString("[General]\n")
	b.WriteString("loglevel = notify\n")
	if !surfboard {
		b.WriteString("bypass-system = true\n")
		b.WriteString("skip-proxy = 127.0.0.1,192.168.0.0/16,10.0.0.0/8,172.16.0.0/12,100.64.0.0/10,localhost,*.local\n")
		b.WriteString("bypass-tun = 192.168.0.0/16,10.0.0.0/8,172.16.0.0/12\n")
	}
	b.WriteString("dns-server = 119.29.29.29, 223.5.5.5\n")

	b.WriteString("\n[Proxy]\n")
	b.WriteString("DIRECT = direct\n")
	for _, n := range nodes {
		if line := surgeProxyLine(n, opt); line != "" {
			b.WriteString(n.Name + line + "\n")
		}
	}

	groups := resolveGroups(plan.Groups, nodes)
	b.WriteString("\n[Proxy Group]\n")
	for _, g := range opt.Services.Groups {
		if len(g.Members) == 0 {
			continue
		}
		b.WriteString(g.Name + policyGroupHead(g) + "\n")
	}
	for _, g := range groups {
		if len(g.Members) == 0 {
			continue
		}
		b.WriteString(g.Name + groupHead(g) + "\n")
	}

	if plan != nil || len(opt.Services.Rules) > 0 {
		b.WriteString("\n[Rule]\n")
		if opt.Hardening.NTPDirect {
			for _, line := range ntpRules("DIRECT") {
				b.WriteString(line + "\n")
			}
		}
		for _, r := range opt.Services.Rules {
			for _, line := range surgeRuleLine(rules.Rule{Type: r.Type, Payload: r.Payload}, r.Group) {
				b.WriteString(line + "\n")
			}
		}
		if plan != nil {
			for _, r := range plan.Rules {
				for _, line := range surgeRuleLine(r, r.Group) {
					b.WriteString(line + "\n")
				}
			}
		}
	}
	return []byte(b.String()), nil
}
