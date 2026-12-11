package emit

import (
	"fmt"
	"strconv"
	"strings"

	"subclean/internal/model"
	"subclean/internal/rules"
)

func loonProxyLine(n model.Node, opt Options) string {
	skipCert := n.Insecure || opt.SkipCertCheck
	switch n.Type {
	case model.TypeSS:
		line := fmt.Sprintf("%s = Shadowsocks,%s,%d,%s,\"%s\"", n.Name, n.Server, n.Port, n.Cipher, n.Password)
		if opt.UDP {
			line += ",udp=true"
		}
		return line
	case model.TypeSSR:
		return fmt.Sprintf("%s = ShadowsocksR,%s,%d,%s,\"%s\",protocol=%s,protocol-param=%s,obfs=%s,obfs-param=%s",
			n.Name, n.Server, n.Port, n.Cipher, n.Password,
			orDefault(n.Protocol, "origin"), n.ProtocolParam, orDefault(n.Obfs, "plain"), n.ObfsParam)
	case model.TypeVMess:
		line := fmt.Sprintf("%s = VMess,%s,%d,%s,\"%s\"", n.Name, n.Server, n.Port, orDefault(n.Security, "auto"), n.UUID)
		if n.Network == "ws" {
			line += fmt.Sprintf(",transport=true,path=%s,host=%s", orDefault(n.Path, "/"), n.Host)
		}
		if n.TLS {
			line += fmt.Sprintf(",over-tls=true,tls-name=%s", n.SNI)
		}
		if skipCert {
			line += ",skip-cert-verify=true"
		}
		return line
	case model.TypeTrojan:
		line := fmt.Sprintf("%s = Trojan,%s,%d,\"%s\",over-tls=true", n.Name, n.Server, n.Port, n.Password)
		if n.SNI != "" {
			line += ",tls-name=" + n.SNI
		}
		if n.Network == "ws" {
			line += fmt.Sprintf(",transport=true,path=%s,host=%s", orDefault(n.Path, "/"), n.Host)
		}
		if skipCert {
			line += ",skip-cert-verify=true"
		}
		return line
	case model.TypeVLESS:
		line := fmt.Sprintf("%s = VLESS,%s,%d,\"%s\"", n.Name, n.Server, n.Port, n.UUID)
		if n.Network != "" {
			line += ",transport=" + n.Network
		}
		if n.Path != "" {
			line += ",path=" + n.Path
		}
		if n.Host != "" {
			line += ",host=" + n.Host
		}
		if n.TLS || n.Reality {
			line += ",over-tls=true"
			if n.SNI != "" {
				line += ",tls-name=" + n.SNI
			}
		}
		if n.Flow != "" {
			line += ",flow=" + n.Flow
		}
		if n.Reality {
			line += ",public-key=" + n.PublicKey + ",short-id=" + n.ShortID
		}
		if skipCert {
			line += ",skip-cert-verify=true"
		}
		return line
	case model.TypeHysteria2:
		line := fmt.Sprintf("%s = Hysteria2,%s,%d,\"%s\"", n.Name, n.Server, n.Port, n.Password)
		if n.DownMbps > 0 {
			line += ",download-bandwidth=" + strconv.Itoa(n.DownMbps)
		}
		if n.SNI != "" {
			line += ",tls-name=" + n.SNI
		}
		if skipCert {
			line += ",skip-cert-verify=true"
		}
		return line
	case model.TypeSocks5:
		line := fmt.Sprintf("%s = socks5,%s,%d", n.Name, n.Server, n.Port)
		if n.Username != "" {
			line += fmt.Sprintf(",\"%s\",\"%s\"", n.Username, n.Password)
		}
		return line
	case model.TypeHTTP:
		line := fmt.Sprintf("%s = http,%s,%d", n.Name, n.Server, n.Port)
		if n.Username != "" {
			line += fmt.Sprintf(",\"%s\",\"%s\"", n.Username, n.Password)
		}
		if n.TLS {
			line += ",over-tls=true"
		}
		return line
	}
	return ""
}

func renderLoon(nodes []model.Node, plan *rules.Plan, opt Options) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, ErrNoNode
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# 订阅清洗台 subclean — 自动生成，节点数: %d\n\n", len(nodes))

	b.WriteString("[General]\n")
	b.WriteString("internet-test-url = http://www.gstatic.com/generate_204\n")
	b.WriteString("proxy-test-url = http://www.gstatic.com/generate_204\n")
	b.WriteString("ipv6 = false\n\n")

	b.WriteString("[Proxy]\n")
	for _, n := range nodes {
		if line := loonProxyLine(n, opt); line != "" {
			b.WriteString(line + "\n")
		}
	}

	groups := resolveGroups(plan.Groups, nodes)
	b.WriteString("\n[Proxy Group]\n")
	writeLoonGroup := func(name, typ string, members []string, url string, interval int) {
		mapped := make([]string, 0, len(members))
		for _, m := range members {
			switch {
			case m == "DIRECT":
				mapped = append(mapped, "DIRECT")
			case m == "REJECT":
				mapped = append(mapped, "REJECT")
			default:
				mapped = append(mapped, m)
			}
		}
		if len(mapped) == 0 {
			mapped = append(mapped, "DIRECT")
		}
		switch typ {
		case "url-test":
			fmt.Fprintf(&b, "%s = url-test,%s,url=%s,interval=%d\n", name, strings.Join(mapped, ","),
				orDefault(url, defaultTestURL), maxInt(interval, 60))
		case "fallback":
			fmt.Fprintf(&b, "%s = fallback,%s,url=%s,interval=%d\n", name, strings.Join(mapped, ","),
				orDefault(url, defaultTestURL), maxInt(interval, 60))
		default:
			fmt.Fprintf(&b, "%s = select,%s\n", name, strings.Join(mapped, ","))
		}
	}
	for _, g := range opt.Services.Groups {
		writeLoonGroup(g.Name, g.Type, g.Members, g.URL, g.Interval)
	}
	for _, g := range groups {
		writeLoonGroup(g.Name, g.Type, g.Members, g.URL, g.Interval)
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
