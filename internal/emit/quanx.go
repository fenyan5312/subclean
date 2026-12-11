package emit

import (
	"fmt"
	"strconv"
	"strings"

	"subclean/internal/model"
	"subclean/internal/rules"
)

func quanxProxyLine(n model.Node, opt Options) string {
	params := []string{}
	switch n.Type {
	case model.TypeSS:
		params = append(params, "shadowsocks="+n.Addr(), "method="+n.Cipher, "password="+n.Password)
		if opt.UDP {
			params = append(params, "udp-relay=true")
		}
		if opt.TFO {
			params = append(params, "fast-open=true")
		}
		if n.Plugin != "" {
			opts := parsePluginOpts(n.PluginOpts)
			if h := orDefault(opts["obfs-host"], opts["host"]); h != "" {
				params = append(params, "obfs="+orDefault(opts["obfs"], "http"), "obfs-host="+h)
			}
		}
	case model.TypeSSR:
		params = append(params, "shadowsocksr="+n.Addr(), "method="+n.Cipher, "password="+n.Password,
			"protocol="+orDefault(n.Protocol, "origin"), "protocol-param="+n.ProtocolParam,
			"obfs="+orDefault(n.Obfs, "plain"), "obfs-param="+n.ObfsParam)
	case model.TypeVMess:
		params = append(params, "vmess="+n.Addr(), "method="+orDefault(n.Security, "chacha20-poly1305"), "password="+n.UUID)
		if n.Network == "ws" {
			obfs := "ws"
			if n.TLS {
				obfs = "wss"
			}
			params = append(params, "obfs="+obfs, "obfs-host="+orDefault(n.Host, n.SNI), "obfs-uri="+orDefault(n.Path, "/"))
			if n.Insecure || opt.SkipCertCheck {
				params = append(params, "tls-verification=false")
			}
		}
		if opt.UDP {
			params = append(params, "udp-relay=true")
		}
		if opt.TFO {
			params = append(params, "fast-open=true")
		}
	case model.TypeTrojan:
		params = append(params, "trojan="+n.Addr(), "password="+n.Password, "over-tls=true")
		if n.SNI != "" {
			params = append(params, "tls-host="+n.SNI)
		}
		if n.Insecure || opt.SkipCertCheck {
			params = append(params, "tls-verification=false")
		}
		if opt.UDP {
			params = append(params, "udp-relay=true")
		}
	case model.TypeSocks5:
		params = append(params, "socks5="+n.Addr())
		if n.Username != "" {
			params = append(params, "username="+n.Username, "password="+n.Password)
		}
	case model.TypeHTTP:
		params = append(params, "http="+n.Addr())
		if n.Username != "" {
			params = append(params, "username="+n.Username, "password="+n.Password)
		}
		if n.TLS {
			params = append(params, "over-tls=true")
		}
	default:
		return ""
	}
	params = append(params, "tag="+n.Name)
	return strings.Join(params, ", ")
}

func quanxRuleLine(r rules.Rule, group string) []string {
	switch r.Type {
	case "MATCH":
		return []string{"final, " + group}
	case "DOMAIN":
		return []string{"host, " + r.Payload + ", " + group}
	case "DOMAIN-SUFFIX":
		return []string{"host-suffix, " + r.Payload + ", " + group}
	case "DOMAIN-KEYWORD":
		return []string{"host-keyword, " + r.Payload + ", " + group}
	case "DOMAIN-REGEX":
		return []string{"host-regex, " + r.Payload + ", " + group}
	case "IP-CIDR", "IP-CIDR6":
		line := "ip-cidr, " + r.Payload + ", " + group
		if r.Extra == "no-resolve" || r.Extra == "" {
			line += ", no-resolve"
		}
		return []string{line}
	case "GEOIP":
		if strings.EqualFold(r.Payload, "LAN") {
			return []string{
				"ip-cidr, 127.0.0.0/8, " + group + ", no-resolve",
				"ip-cidr, 10.0.0.0/8, " + group + ", no-resolve",
				"ip-cidr, 172.16.0.0/12, " + group + ", no-resolve",
				"ip-cidr, 192.168.0.0/16, " + group + ", no-resolve",
			}
		}
		return []string{"geoip, " + r.Payload + ", " + group}
	case "DST-PORT":
		return []string{"dst-port, " + r.Payload + ", " + group}
	case "PROCESS-NAME":
		return nil
	}
	return nil
}

func renderQuanX(nodes []model.Node, plan *rules.Plan, opt Options) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, ErrNoNode
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# 订阅清洗台 subclean — 自动生成，节点数: %d\n\n", len(nodes))

	b.WriteString("[general]\n")
	b.WriteString("server_check_url=http://www.gstatic.com/generate_204\n")
	b.WriteString("network_check_url=http://www.gstatic.com/generate_204\n\n")

	b.WriteString("[dns]\n")
	b.WriteString("server=223.5.5.5\nserver=119.29.29.29\n\n")

	groups := resolveGroups(plan.Groups, nodes)
	b.WriteString("[policy]\n")
	writeQXGroup := func(name, typ string, members []string, url string, interval, tolerance int) {
		mapped := make([]string, 0, len(members))
		for _, m := range members {
			switch {
			case m == "DIRECT":
				mapped = append(mapped, "direct")
			case m == "REJECT":
				mapped = append(mapped, "reject")
			default:
				mapped = append(mapped, m)
			}
		}
		if len(mapped) == 0 {
			mapped = append(mapped, "direct")
		}
		switch typ {
		case "url-test", "fallback":
			fmt.Fprintf(&b, "url-latency-benchmark=%s, server-tag-regex=^(%s)$, check-interval=%d",
				name, strings.Join(escapeRegexMembers(mapped), "|"), maxInt(interval, 60))
			if tolerance > 0 {
				fmt.Fprintf(&b, ", tolerance=%d", tolerance)
			}
			b.WriteString("\n")
		default:
			fmt.Fprintf(&b, "static=%s, %s\n", name, strings.Join(mapped, ", "))
		}
	}
	for _, g := range opt.Services.Groups {
		writeQXGroup(g.Name, g.Type, g.Members, g.URL, g.Interval, g.Tolerance)
	}
	for _, g := range groups {
		writeQXGroup(g.Name, g.Type, g.Members, g.URL, g.Interval, g.Tolerance)
	}
	b.WriteString("\n[server_local]\n")
	for _, n := range nodes {
		if line := quanxProxyLine(n, opt); line != "" {
			b.WriteString(line + "\n")
		}
	}

	if plan != nil || len(opt.Services.Rules) > 0 {
		b.WriteString("\n[filter_local]\n")
		if opt.Hardening.NTPDirect {
			for _, line := range ntpRules("DIRECT") {
				b.WriteString(line + "\n")
			}
		}
		for _, r := range opt.Services.Rules {
			for _, line := range quanxRuleLine(rules.Rule{Type: r.Type, Payload: r.Payload}, r.Group) {
				b.WriteString(line + "\n")
			}
		}
		if plan != nil {
			for _, r := range plan.Rules {
				for _, line := range quanxRuleLine(r, r.Group) {
					b.WriteString(line + "\n")
				}
			}
		}
	}
	return []byte(b.String()), nil
}

func escapeRegexMembers(members []string) []string {
	out := make([]string, 0, len(members))
	for _, m := range members {
		out = append(out, strings.ReplaceAll(m, " ", `\ `))
	}
	return out
}

var _ = strconv.Itoa
