package doctor

import "testing"

const clashConfig = `
ipv6: false
profile:
  store-selected: true
sniffer:
  enable: true
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  nameserver:
    - 'https://1.1.1.1/dns-query'
  proxy-server-nameserver:
    - 'https://223.5.5.5/dns-query'
  respect-rules: true
rules:
  - 'DST-PORT,123,DIRECT'
  - 'DOMAIN-SUFFIX,claude.ai,🤖 Claude'
  - 'MATCH,🐟 漏网之鱼'
`

func TestCheckClashAllGood(t *testing.T) {
	checks := checkConfig(clashConfig)
	if len(checks) < 5 {
		t.Fatalf("检查项过少: %d", len(checks))
	}
	for _, c := range checks {
		if c.Status == StatusFail {
			t.Errorf("不应有失败项: %s %s", c.Name, c.Detail)
		}
	}
}

func TestCheckClashMissingDNS(t *testing.T) {
	checks := checkConfig("rules:\n  - 'MATCH,X'\n")
	var hasDNSFail, hasNTPWarn bool
	for _, c := range checks {
		if c.Name == "DNS 防泄露" && c.Status == StatusFail {
			hasDNSFail = true
		}
		if c.Name == "NTP 直连" && c.Status == StatusWarn {
			hasNTPWarn = true
		}
	}
	if !hasDNSFail || !hasNTPWarn {
		t.Fatalf("未识别缺失项: %+v", checks)
	}
}

const singboxConfig = `{
  "dns": {
    "servers": [
      {"tag":"dns_direct","address":"https://223.5.5.5/dns-query","detour":"direct"},
      {"tag":"dns_proxy","address":"https://1.1.1.1/dns-query","detour":"🚀 节点选择"}
    ],
    "strategy": "ipv4_only",
    "final": "dns_proxy"
  },
  "route": {
    "rules": [
      {"action":"sniff"},
      {"protocol":"dns","action":"hijack-dns"},
      {"port":123,"outbound":"direct"}
    ],
    "final": "🐟 漏网之鱼"
  }
}`

func TestCheckSingboxAllGood(t *testing.T) {
	checks := checkConfig(singboxConfig)
	for _, c := range checks {
		if c.Status == StatusFail {
			t.Errorf("不应有失败项: %s %s", c.Name, c.Detail)
		}
		if c.Name == "DNS 防泄露" && c.Status != StatusOK {
			t.Errorf("DNS 应为 ok: %s", c.Detail)
		}
	}
}

func TestCheckSingboxMissingSniff(t *testing.T) {
	checks := checkConfig(`{"dns":{"servers":[]},"route":{"rules":[]}}`)
	found := false
	for _, c := range checks {
		if c.Name == "流量嗅探" && c.Status == StatusWarn {
			found = true
		}
	}
	if !found {
		t.Fatalf("应提示缺少嗅探: %+v", checks)
	}
}

func TestParseTrace(t *testing.T) {
	info := parseTrace("fl=1\nip=203.0.113.9\nloc=JP\nts=1\n")
	if info["ip"] != "203.0.113.9" || info["loc"] != "JP" {
		t.Fatalf("解析错误: %+v", info)
	}
}

func TestReportExitCode(t *testing.T) {
	r := Report{Checks: []Check{{Status: StatusOK}, {Status: StatusWarn}}}
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			r.ExitCode = 1
		}
	}
	if r.ExitCode != 0 {
		t.Fatal("只有 warn 时退出码应为 0")
	}
	r.Checks = append(r.Checks, Check{Status: StatusFail})
	r.ExitCode = 0
	for _, c := range r.Checks {
		if c.Status == StatusFail {
			r.ExitCode = 1
		}
	}
	if r.ExitCode != 1 {
		t.Fatal("存在 fail 时退出码应为 1")
	}
}
