package emit

import (
	"crypto/sha1"
	"encoding/hex"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"subclean/internal/model"
	"subclean/internal/rules"
)

// providerThreshold 超过该条数的规则集改用 rule-providers 远程引用。
const providerThreshold = 20000

// yq 用单引号包裹任意字符串，保证 YAML 安全。
func yq(s string) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func yb(v bool) string {
	if v {
		return "true"
	}
	return "false"
}

// ---------- proxies ----------

func clashProxyLine(n model.Node, opt Options) string {
	fields := []string{
		"name: " + yq(n.Name),
		"type: " + n.Type,
		"server: " + yq(n.Server),
		"port: " + strconv.Itoa(n.Port),
	}
	add := func(k, v string) { fields = append(fields, k+": "+v) }
	addIf := func(k, v string) {
		if v != "" {
			add(k, v)
		}
	}
	addBool := func(k string, v bool) {
		if v {
			add(k, "true")
		}
	}
	// TLS 指纹：未显式指定时，硬化开启则补 chrome，降低被识别为脚本客户端的概率
	addFingerprint := func() {
		fp := n.Fingerprint
		if fp == "" && opt.Hardening.Fingerprint {
			fp = "chrome"
		}
		if fp != "" {
			add("client-fingerprint", yq(fp))
		}
	}

	switch n.Type {
	case model.TypeSS:
		add("cipher", yq(n.Cipher))
		add("password", yq(n.Password))
		if n.Plugin != "" {
			plugin := normalizeSSPlugin(n.Plugin)
			add("plugin", yq(plugin))
			if opts := clashPluginOpts(n); opts != "" {
				add("plugin-opts", opts)
			}
		}
	case model.TypeSSR:
		add("cipher", yq(n.Cipher))
		add("password", yq(n.Password))
		add("protocol", yq(orDefault(n.Protocol, "origin")))
		addIf("protocol-param", yq(n.ProtocolParam))
		add("obfs", yq(orDefault(n.Obfs, "plain")))
		addIf("obfs-param", yq(n.ObfsParam))
	case model.TypeVMess:
		add("uuid", yq(n.UUID))
		add("alterId", strconv.Itoa(n.AlterID))
		add("cipher", yq(orDefault(n.Security, "auto")))
		addBool("tls", n.TLS)
		addIf("servername", yq(n.SNI))
		addBool("skip-cert-verify", n.Insecure || opt.SkipCertCheck)
		addIf("network", yq(n.Network))
		addTransport(n, &fields)
		addALPN(n, &fields)
		addFingerprint()
	case model.TypeVLESS:
		add("uuid", yq(n.UUID))
		addBool("tls", n.TLS)
		addIf("servername", yq(n.SNI))
		addIf("flow", yq(n.Flow))
		addBool("skip-cert-verify", n.Insecure || opt.SkipCertCheck)
		addIf("network", yq(n.Network))
		addTransport(n, &fields)
		addALPN(n, &fields)
		addFingerprint()
		if n.Reality {
			add("reality-opts", fmt.Sprintf("{public-key: %s, short-id: %s}", yq(n.PublicKey), yq(n.ShortID)))
		}
	case model.TypeTrojan:
		add("password", yq(n.Password))
		addIf("sni", yq(n.SNI))
		addBool("skip-cert-verify", n.Insecure || opt.SkipCertCheck)
		addIf("network", yq(n.Network))
		addTransport(n, &fields)
		addALPN(n, &fields)
		addFingerprint()
	case model.TypeHysteria2:
		add("password", yq(n.Password))
		addIf("sni", yq(n.SNI))
		addBool("skip-cert-verify", n.Insecure || opt.SkipCertCheck)
		addIf("obfs", yq(n.Obfs))
		addIf("obfs-password", yq(n.ObfsPassword))
		if n.UpMbps > 0 {
			add("up", strconv.Itoa(n.UpMbps))
		}
		if n.DownMbps > 0 {
			add("down", strconv.Itoa(n.DownMbps))
		}
		addALPN(n, &fields)
	case model.TypeTUIC:
		add("uuid", yq(n.UUID))
		add("password", yq(n.Password))
		addIf("sni", yq(n.SNI))
		addBool("skip-cert-verify", n.Insecure || opt.SkipCertCheck)
		addIf("congestion-controller", yq(n.CongestionControl))
		addIf("udp-relay-mode", yq(n.UDPRelayMode))
		addALPN(n, &fields)
	case model.TypeSocks5:
		addIf("username", yq(n.Username))
		addIf("password", yq(n.Password))
		addBool("tls", n.TLS)
		addBool("skip-cert-verify", n.Insecure || opt.SkipCertCheck)
	case model.TypeHTTP:
		addIf("username", yq(n.Username))
		addIf("password", yq(n.Password))
		addBool("tls", n.TLS)
		addBool("skip-cert-verify", n.Insecure || opt.SkipCertCheck)
	}

	if opt.UDP && supportsUDP(n.Type) {
		add("udp", "true")
	}
	if opt.TFO && supportsTFO(n.Type) {
		add("tfo", "true")
	}
	return "  - {" + strings.Join(fields, ", ") + "}\n"
}

func orDefault(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func supportsUDP(t string) bool {
	switch t {
	case model.TypeSS, model.TypeSSR, model.TypeVMess, model.TypeVLESS, model.TypeTrojan, model.TypeSocks5, model.TypeTUIC:
		return true
	}
	return false
}

func supportsTFO(t string) bool {
	switch t {
	case model.TypeSS, model.TypeVMess, model.TypeVLESS, model.TypeTrojan, model.TypeTUIC, model.TypeSocks5:
		return true
	}
	return false
}

func normalizeSSPlugin(plugin string) string {
	switch strings.ToLower(plugin) {
	case "obfs-local", "simple-obfs", "obfs":
		return "obfs"
	case "v2ray-plugin":
		return "v2ray-plugin"
	case "shadow-tls":
		return "shadow-tls"
	}
	return plugin
}

func parsePluginOpts(opts string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(opts, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if k, v, ok := strings.Cut(part, "="); ok {
			out[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		} else {
			out[strings.ToLower(part)] = "true"
		}
	}
	return out
}

func clashPluginOpts(n model.Node) string {
	opts := parsePluginOpts(n.PluginOpts)
	switch strings.ToLower(n.Plugin) {
	case "obfs-local", "simple-obfs", "obfs":
		mode := opts["obfs"]
		if mode == "" {
			mode = opts["mode"]
		}
		if mode == "" {
			mode = "http"
		}
		host := opts["obfs-host"]
		if host == "" {
			host = opts["host"]
		}
		if host == "" {
			return "{mode: " + yq(mode) + "}"
		}
		return "{mode: " + yq(mode) + ", host: " + yq(host) + "}"
	case "v2ray-plugin":
		mode := orDefault(opts["mode"], "websocket")
		parts := []string{"mode: " + yq(mode)}
		if h := opts["host"]; h != "" {
			parts = append(parts, "host: "+yq(h))
		}
		if p := opts["path"]; p != "" {
			parts = append(parts, "path: "+yq(p))
		}
		if _, tls := opts["tls"]; tls {
			parts = append(parts, "tls: true")
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case "shadow-tls":
		parts := []string{}
		if h := opts["host"]; h != "" {
			parts = append(parts, "host: "+yq(h))
		}
		if p := opts["password"]; p != "" {
			parts = append(parts, "password: "+yq(p))
		}
		if v := opts["version"]; v != "" {
			parts = append(parts, "version: "+v)
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return ""
}

func addTransport(n model.Node, fields *[]string) {
	switch n.Network {
	case "ws":
		opts := "path: " + yq(orDefault(n.Path, "/"))
		if n.Host != "" {
			opts += ", headers: {Host: " + yq(n.Host) + "}"
		}
		*fields = append(*fields, "ws-opts: {"+opts+"}")
	case "grpc":
		*fields = append(*fields, "grpc-opts: {grpc-service-name: "+yq(strings.TrimPrefix(n.Path, "/"))+"}")
	case "h2":
		opts := "path: " + yq(orDefault(n.Path, "/"))
		if n.Host != "" {
			opts += ", host: [" + yq(n.Host) + "]"
		}
		*fields = append(*fields, "h2-opts: {"+opts+"}")
	case "http":
		opts := []string{}
		if n.Path != "" {
			opts = append(opts, "path: ["+yq(n.Path)+"]")
		}
		if n.Host != "" {
			opts = append(opts, "headers: {Host: ["+yq(n.Host)+"]}")
		}
		if len(opts) > 0 {
			*fields = append(*fields, "http-opts: {"+strings.Join(opts, ", ")+"}")
		}
	}
}

func addALPN(n model.Node, fields *[]string) {
	if len(n.ALPN) == 0 {
		return
	}
	quoted := make([]string, 0, len(n.ALPN))
	for _, a := range n.ALPN {
		quoted = append(quoted, yq(a))
	}
	*fields = append(*fields, "alpn: ["+strings.Join(quoted, ", ")+"]")
}

// ---------- groups ----------

type resolvedGroup struct {
	rules.Group
	Members []string
}

var refRe = regexp.MustCompile(`^\[\](.+)$`)

func resolveGroups(groups []rules.Group, nodes []model.Node) []resolvedGroup {
	names := make([]string, 0, len(nodes))
	for _, n := range nodes {
		names = append(names, n.Name)
	}
	groupNames := make(map[string]bool, len(groups))
	for _, g := range groups {
		groupNames[g.Name] = true
	}

	out := make([]resolvedGroup, 0, len(groups))
	for _, g := range groups {
		rg := resolvedGroup{Group: g}
		seen := map[string]bool{}
		addMember := func(m string) {
			if m == "" || m == g.Name || seen[m] {
				return
			}
			seen[m] = true
			rg.Members = append(rg.Members, m)
		}

		for _, item := range g.Items {
			if m := refRe.FindStringSubmatch(strings.TrimSpace(item)); m != nil {
				target := strings.TrimSpace(m[1])
				if target == g.Name {
					continue
				}
				if isDirective(target) {
					if g.Type == "select" || g.Type == "relay" {
						addMember(normalizeDirective(target))
					}
					continue
				}
				if groupNames[target] {
					if g.Type == "select" || g.Type == "relay" {
						addMember(target)
					}
					continue
				}
				continue
			}
			// 正则匹配节点名
			re, err := regexp.Compile("(?i)" + strings.TrimSpace(item))
			if err != nil {
				if containsStr(names, item) {
					addMember(item)
				}
				continue
			}
			for _, name := range names {
				if re.MatchString(name) {
					addMember(name)
				}
			}
		}

		// 空的自动测速组会直接报错，兜底塞全部节点
		if len(rg.Members) == 0 {
			for _, name := range names {
				addMember(name)
			}
		}
		if len(rg.Members) == 0 {
			addMember("DIRECT")
		}
		out = append(out, rg)
	}
	return out
}

func containsStr(list []string, s string) bool {
	for _, it := range list {
		if it == s {
			return true
		}
	}
	return false
}

func isDirective(s string) bool {
	switch strings.ToUpper(s) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE":
		return true
	}
	return false
}

func normalizeDirective(s string) string {
	u := strings.ToUpper(s)
	switch u {
	case "REJECT-DROP":
		return "REJECT"
	case "PASS", "COMPATIBLE":
		return "DIRECT"
	}
	return u
}

// ---------- rules ----------

func providerName(source string) string {
	base := source
	if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".list")
	base = strings.TrimSuffix(base, ".txt")
	var b strings.Builder
	for _, r := range base {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	sum := sha1.Sum([]byte(source))
	suffix := hex.EncodeToString(sum[:])[:6]
	return "rs-" + b.String() + "-" + suffix
}

const defaultTestURL = "http://www.gstatic.com/generate_204"

func writeClashGroup(b *strings.Builder, name, typ, url string, interval, tolerance int, members []string) {
	b.WriteString("  - name: " + yq(name) + "\n")
	b.WriteString("    type: " + typ + "\n")
	if typ == "url-test" || typ == "fallback" || typ == "load-balance" {
		b.WriteString("    url: " + yq(orDefault(url, defaultTestURL)) + "\n")
		fmt.Fprintf(b, "    interval: %d\n", maxInt(interval, 60))
		if tolerance > 0 {
			fmt.Fprintf(b, "    tolerance: %d\n", tolerance)
		}
	}
	b.WriteString("    proxies:\n")
	for _, m := range members {
		b.WriteString("      - " + yq(m) + "\n")
	}
}

// renderClash 生成 Mihomo / Clash 配置。
func renderClash(nodes []model.Node, plan *rules.Plan, opt Options) ([]byte, error) {
	if len(nodes) == 0 {
		return nil, ErrNoNode
	}
	var b strings.Builder
	b.Grow(len(nodes)*180 + 8192)

	b.WriteString("# 订阅清洗台 subclean — 自动生成\n")
	fmt.Fprintf(&b, "# 节点数: %d\n", len(nodes))
	b.WriteString("mixed-port: 7890\nallow-lan: true\nmode: rule\nlog-level: info\nexternal-controller: 127.0.0.1:9090\n")
	writeClashHardening(&b, opt.Hardening)

	b.WriteString("proxies:\n")
	for _, n := range nodes {
		b.WriteString(clashProxyLine(n, opt))
	}

	var baseGroups []resolvedGroup
	if plan != nil && len(plan.Groups) > 0 && opt.Groups {
		baseGroups = resolveGroups(plan.Groups, nodes)
	}

	groupNames := map[string]bool{"DIRECT": true, "REJECT": true}
	for _, g := range baseGroups {
		groupNames[g.Name] = true
	}
	for _, g := range opt.Services.Groups {
		groupNames[g.Name] = true
	}

	b.WriteString("proxy-groups:\n")
	for _, g := range opt.Services.Groups {
		writeClashGroup(&b, g.Name, g.Type, g.URL, g.Interval, g.Tolerance, g.Members)
	}
	for _, g := range baseGroups {
		writeClashGroup(&b, g.Name, g.Type, g.URL, g.Interval, g.Tolerance, g.Members)
	}
	if len(baseGroups) == 0 {
		names := make([]string, 0, len(nodes)+1)
		for _, n := range nodes {
			names = append(names, n.Name)
		}
		names = append(names, "DIRECT")
		writeClashGroup(&b, "🚀 节点选择", "select", "", 0, 0, names)
	}

	// 大规则集 → rule-providers
	counts := map[string]int{}
	if plan != nil {
		for _, r := range plan.Rules {
			if r.Source != "" {
				counts[r.Source]++
			}
		}
	}
	providers := map[string]string{}
	var providerOrder []string
	for src, n := range counts {
		if n > providerThreshold && strings.HasPrefix(src, "http") {
			name := providerName(src)
			providers[src] = name
			providerOrder = append(providerOrder, src)
		}
	}
	if len(providers) > 0 {
		b.WriteString("rule-providers:\n")
		for _, src := range providerOrder {
			name := providers[src]
			b.WriteString("  " + name + ":\n")
			b.WriteString("    type: http\n    behavior: classic\n")
			b.WriteString("    url: " + yq(src) + "\n")
			b.WriteString("    path: " + yq("./ruleset/"+name+".yaml") + "\n")
			b.WriteString("    interval: 86400\n")
		}
	}

	b.WriteString("rules:\n")
	if opt.Hardening.NTPDirect {
		for _, line := range ntpRules("DIRECT") {
			b.WriteString("  - " + yq(line) + "\n")
		}
	}
	// 服务规则优先于通用规则
	for _, r := range opt.Services.Rules {
		if !groupNames[r.Group] {
			continue
		}
		b.WriteString("  - " + yq(r.Type+","+r.Payload+","+r.Group) + "\n")
	}
	if plan == nil {
		b.WriteString("  - " + yq("MATCH,🚀 节点选择") + "\n")
		return []byte(b.String()), nil
	}
	emittedProvider := map[string]bool{}
	for _, r := range plan.Rules {
		if name, ok := providers[r.Source]; ok {
			key := name + "|" + r.Group
			if emittedProvider[key] {
				continue
			}
			emittedProvider[key] = true
			b.WriteString("  - " + yq("RULE-SET,"+name+","+r.Group) + "\n")
			continue
		}
		for _, line := range clashRuleLines(r) {
			b.WriteString("  - " + yq(line) + "\n")
		}
	}
	return []byte(b.String()), nil
}

// clashRuleLines 把一条规则翻译成 Clash 规则行（GEOIP,LAN 展开为内网网段）。
func clashRuleLines(r rules.Rule) []string {
	if r.Type == "MATCH" {
		return []string{"MATCH," + r.Group}
	}
	if r.Type == "GEOIP" && strings.EqualFold(r.Payload, "LAN") {
		nets := []string{"127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "::1/128", "fc00::/7", "fe80::/10"}
		out := make([]string, 0, len(nets))
		for _, cidr := range nets {
			typ := "IP-CIDR"
			if strings.Contains(cidr, ":") {
				typ = "IP-CIDR6"
			}
			out = append(out, typ+","+cidr+","+r.Group+",no-resolve")
		}
		return out
	}
	line := r.Type + "," + r.Payload + "," + r.Group
	if r.Extra != "" {
		line += "," + r.Extra
	} else if (r.Type == "IP-CIDR" || r.Type == "IP-CIDR6" || r.Type == "GEOIP") && r.Type != "GEOIP" {
		line += ",no-resolve"
	}
	return []string{line}
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
