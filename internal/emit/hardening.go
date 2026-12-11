package emit

import "strings"

// 本文件集中放「安全与一致性」相关的配置块，避免散落在各 target 渲染器里。

func writeClashHardening(b *strings.Builder, h Hardening) {
	if h.NoIPv6 {
		b.WriteString("ipv6: false\n")
	}
	if h.AILock {
		b.WriteString("profile:\n  store-selected: true\n")
	}
	if h.Sniff {
		b.WriteString(`sniffer:
  enable: true
  force-dns-mapping: true
  parse-pure-ip: true
  override-destination: false
  sniff:
    HTTP:
      ports: [80, 8080-8880]
      override-destination: true
    TLS:
      ports: [443, 8443]
    QUIC:
      ports: [443, 8443]
  skip-domain:
    - "Mijia Cloud"
    - "+.push.apple.com"
`)
	}
	if h.DNS {
		b.WriteString(clashDNSBlock(h))
	}
}

// clashDNSBlock 生成防泄露 DNS 配置。
//
// 关键点：
//   - DoH 端点全部使用 IP 字面量，避免「解析 DoH 域名要先有 DNS」的死循环；
//   - proxy-server-nameserver 单独解析节点域名，避免节点域名走错 DNS 或被污染；
//   - respect-rules 让 DNS 查询本身也走分流，代理域名的解析不会从本地直连漏出；
//   - fake-ip-filter 排除 NTP / 局域网 / 连通性探测，避免时间同步被 fake-ip 破坏。
func clashDNSBlock(h Hardening) string {
	var b strings.Builder
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	if h.NoIPv6 {
		b.WriteString("  ipv6: false\n")
	}
	b.WriteString("  listen: 127.0.0.1:1053\n")
	if h.FakeIP {
		b.WriteString("  enhanced-mode: fake-ip\n")
		b.WriteString("  fake-ip-range: 198.18.0.1/16\n")
		b.WriteString(`  fake-ip-filter:
    - '*.lan'
    - '*.local'
    - '+.local'
    - '+.msftconnecttest.com'
    - '+.msftncsi.com'
    - 'time.*.com'
    - 'time.*.gov'
    - 'time.*.edu.cn'
    - 'time.*.apple.com'
    - 'ntp.*.com'
    - '+.pool.ntp.org'
    - '+.ntp.org.cn'
    - 'localhost.ptlogin2.qq.com'
`)
	} else {
		b.WriteString("  enhanced-mode: normal\n")
	}
	b.WriteString("  default-nameserver:\n    - 223.5.5.5\n    - 119.29.29.29\n")
	b.WriteString("  nameserver:\n    - 'https://1.1.1.1/dns-query'\n    - 'https://8.8.8.8/dns-query'\n")
	b.WriteString("  proxy-server-nameserver:\n    - 'https://223.5.5.5/dns-query'\n    - 'https://119.29.29.29/dns-query'\n")
	b.WriteString("  nameserver-policy:\n")
	b.WriteString("    'geosite:cn,private':\n      - 'https://223.5.5.5/dns-query'\n      - 'https://119.29.29.29/dns-query'\n")
	b.WriteString("  fallback:\n    - 'https://1.1.1.1/dns-query'\n")
	b.WriteString("  fallback-filter:\n    geoip: true\n    geoip-code: CN\n    ipcidr:\n      - 240.0.0.0/4\n")
	b.WriteString("  respect-rules: true\n")
	return b.String()
}

// ntpRules 返回 NTP 直连规则。NTP 走代理会引入时钟漂移，
// 而 VMess / TLS 握手对时间敏感，所以这里强制直连。
func ntpRules(group string) []string {
	if group == "" {
		group = "DIRECT"
	}
	return []string{
		"DST-PORT,123," + group,
		"DOMAIN-SUFFIX,time.windows.com," + group,
		"DOMAIN-SUFFIX,time.cloudflare.com," + group,
		"DOMAIN-SUFFIX,time.google.com," + group,
		"DOMAIN-SUFFIX,time.apple.com," + group,
		"DOMAIN-SUFFIX,pool.ntp.org," + group,
		"DOMAIN-SUFFIX,ntp.aliyun.com," + group,
	}
}
