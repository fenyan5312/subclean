package doctor

import "strings"

// INI 风格客户端（Surge / Surfboard / Loon / QuantumultX）的检查。
//
// 这些客户端没有 Clash 那样的 sniffer / dns 结构化开关，配置项分散在 [General]、
// [dns] 等段落里，而且各家键名不完全一致。所以这里的策略是：
//   - 能确定的（缺少兜底规则、DNS 明文）给 warn/fail；
//   - 客户端自动完成的（嗅探）给 skip，不制造噪音；
//   - 键名存在多种写法时按前缀匹配，宁可少报也不误报。

// parseINI 把 [Section] 形式的配置拆成「段名 → 行」。
func parseINI(text string) map[string][]string {
	out := map[string][]string{}
	section := ""
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section = strings.ToLower(strings.TrimSpace(line[1 : len(line)-1]))
			if _, ok := out[section]; !ok {
				out[section] = nil
			}
			continue
		}
		out[section] = append(out[section], line)
	}
	return out
}

// kvValue 取 key = value 形式的值（键名大小写不敏感）。
func kvValue(lines []string, key string) (string, bool) {
	for _, line := range lines {
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(k), key) {
			return strings.TrimSpace(v), true
		}
	}
	return "", false
}

// encryptedDNS 判断一段 DNS 配置里是否含加密 DNS（DoH/DoT/DoQ）。
func encryptedDNS(v string) bool {
	low := strings.ToLower(v)
	for _, p := range []string{"https://", "tls://", "h3://", "quic://", "doh"} {
		if strings.Contains(low, p) {
			return true
		}
	}
	return false
}

// ruleHas 判断规则段里是否存在某条规则（忽略空格与大小写）。
func ruleHas(lines []string, want string) bool {
	want = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(want), " ", ""))
	for _, line := range lines {
		got := strings.ToLower(strings.ReplaceAll(strings.TrimSpace(line), " ", ""))
		if strings.HasPrefix(got, want) {
			return true
		}
	}
	return false
}

// checkSurgeLike 检查 Surge / Surfboard 配置。
func checkSurgeLike(text string, surfboard bool) []Check {
	ini := parseINI(text)
	general, hasGeneral := ini["general"]
	rules := ini["rule"]

	var out []Check
	add := func(name, status, detail string) { out = append(out, Check{"配置", name, status, detail}) }

	if !hasGeneral {
		add("基础结构", StatusWarn, "缺少 [General] 段，无法确认 DNS 与 IPv6 设置")
	}

	// DNS：Surge 支持 encrypted-dns-server / dns-server 两种写法。
	dnsVal, hasDNS := kvValue(general, "dns-server")
	if enc, ok := kvValue(general, "encrypted-dns-server"); ok {
		dnsVal, hasDNS = enc, true
	}
	switch {
	case !hasDNS:
		add("DNS 防泄露", StatusWarn, "未配置 dns-server，将使用系统 DNS")
	case encryptedDNS(dnsVal):
		add("DNS 防泄露", StatusOK, "已配置加密 DNS")
	default:
		add("DNS 防泄露", StatusWarn, "dns-server 为明文："+dnsVal)
	}

	if v, ok := kvValue(general, "ipv6"); ok && strings.EqualFold(v, "false") {
		add("IPv6", StatusOK, "已禁用")
	} else {
		add("IPv6", StatusWarn, "未禁用 IPv6")
	}

	if ruleHas(rules, "dst-port,123,") {
		add("NTP 直连", StatusOK, "UDP 123 走直连")
	} else {
		add("NTP 直连", StatusWarn, "未发现 DST-PORT,123 规则")
	}

	if ruleHas(rules, "final,") || ruleHas(rules, "match,") {
		add("兜底规则", StatusOK, "存在 FINAL/MATCH")
	} else {
		add("兜底规则", StatusFail, "缺少 FINAL/MATCH，未命中流量行为不确定")
	}

	add("流量嗅探", StatusSkip, "客户端自动嗅探，无需单独配置")
	return out
}

// checkQuanX 检查 QuantumultX 配置。
func checkQuanX(text string) []Check {
	ini := parseINI(text)
	general := ini["general"]
	dnsSec := ini["dns"]
	filter := ini["filter_local"]

	var out []Check
	add := func(name, status, detail string) { out = append(out, Check{"配置", name, status, detail}) }

	// DNS：[dns] server = ... 为主，兼容 [general] dns-server。
	dnsVal, hasDNS := kvValue(dnsSec, "server")
	if v, ok := kvValue(general, "dns-server"); ok && !hasDNS {
		dnsVal, hasDNS = v, true
	}
	switch {
	case !hasDNS:
		add("DNS 防泄露", StatusWarn, "未配置 [dns] server，将使用系统 DNS")
	case encryptedDNS(dnsVal):
		add("DNS 防泄露", StatusOK, "已配置加密 DNS")
	default:
		add("DNS 防泄露", StatusWarn, "DNS 为明文："+dnsVal)
	}

	if v, ok := kvValue(general, "ipv6"); ok && strings.EqualFold(v, "false") {
		add("IPv6", StatusOK, "已禁用")
	} else {
		add("IPv6", StatusWarn, "未显式禁用 IPv6")
	}

	if ruleHas(filter, "dst-port,123,") {
		add("NTP 直连", StatusOK, "UDP 123 走直连")
	} else {
		add("NTP 直连", StatusWarn, "未发现 dst-port,123 规则")
	}

	if ruleHas(filter, "final,") || ruleHas(filter, "match,") {
		add("兜底规则", StatusOK, "存在 final/match")
	} else {
		add("兜底规则", StatusWarn, "未发现 final 规则，未命中流量走默认策略")
	}

	add("流量嗅探", StatusSkip, "客户端自动嗅探，无需单独配置")
	return out
}

// checkLoon 检查 Loon 配置。
func checkLoon(text string) []Check {
	ini := parseINI(text)
	general := ini["general"]
	rules := ini["rule"]

	var out []Check
	add := func(name, status, detail string) { out = append(out, Check{"配置", name, status, detail}) }

	dnsVal, hasDNS := kvValue(general, "dns-server")
	switch {
	case !hasDNS:
		add("DNS 防泄露", StatusWarn, "未配置 dns-server，将使用系统 DNS")
	case encryptedDNS(dnsVal):
		add("DNS 防泄露", StatusOK, "已配置加密 DNS")
	default:
		add("DNS 防泄露", StatusWarn, "dns-server 为明文："+dnsVal)
	}

	if v, ok := kvValue(general, "ipv6"); ok && strings.EqualFold(v, "false") {
		add("IPv6", StatusOK, "已禁用")
	} else {
		add("IPv6", StatusWarn, "未禁用 IPv6")
	}

	if ruleHas(rules, "dst-port,123,") {
		add("NTP 直连", StatusOK, "UDP 123 走直连")
	} else {
		add("NTP 直连", StatusWarn, "未发现 DST-PORT,123 规则")
	}

	if ruleHas(rules, "final,") || ruleHas(rules, "match,") {
		add("兜底规则", StatusOK, "存在 FINAL/MATCH")
	} else {
		add("兜底规则", StatusFail, "缺少 FINAL/MATCH，未命中流量行为不确定")
	}

	add("流量嗅探", StatusSkip, "客户端自动嗅探，无需单独配置")
	return out
}
