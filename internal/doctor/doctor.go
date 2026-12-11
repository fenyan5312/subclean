// Package doctor 做「配置 + 本机」两层一致性自检：
//
//   - 配置层：DNS 防泄露、嗅探、IPv6、NTP 直连是否齐全；
//   - 本机层：时区、NTP 偏差、系统 DNS、IPv6、出口 IP 国家是否与预期一致。
//
// 设计上不依赖浏览器驱动，也不读取任何凭据。
package doctor

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// 状态。
const (
	StatusOK   = "ok"
	StatusWarn = "warn"
	StatusFail = "fail"
	StatusSkip = "skip"
)

// Check 是一条检查结果。
type Check struct {
	Area   string `json:"area"`
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Report 是完整自检报告。
type Report struct {
	Checks   []Check `json:"checks"`
	ExitCode int     `json:"exit_code"`
}

// Options 控制自检范围。
type NamedConfig struct {
	Name    string `json:"name"`
	Content string `json:"content"`
}

type Options struct {
	Config       string        // 单份配置文本（兼容）
	Configs      []NamedConfig // 多份配置，一次性叠加检查
	ExpectRegion string        // 期望出口地区代码（可选）
	SkipNetwork  bool          // 跳过需要联网的检查
	SkipWebRTC   bool          // 跳过 WebRTC/STUN 检查
	Timeout      time.Duration
}

// Run 执行自检。
func Run(ctx context.Context, opt Options) Report {
	var r Report
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 6 * time.Second
	}

	configs := opt.Configs
	if len(configs) == 0 && strings.TrimSpace(opt.Config) != "" {
		configs = []NamedConfig{{Name: "config", Content: opt.Config}}
	}
	if len(configs) == 0 {
		r.Checks = append(r.Checks, Check{"配置", "配置检查", StatusSkip, "未提供配置文本"})
	} else {
		for _, c := range configs {
			area := "配置"
			if len(configs) > 1 || (c.Name != "" && c.Name != "config") {
				area = "配置 · " + c.Name
			}
			r.Checks = append(r.Checks, checkConfigAs(c.Content, area)...)
		}
	}

	// 本机
	tz, offset := time.Now().Zone()
	r.Checks = append(r.Checks, Check{"本机", "时区", StatusOK, fmt.Sprintf("%s (UTC%+d)", tz, offset/3600)})

	if opt.SkipNetwork {
		r.Checks = append(r.Checks, Check{"本机", "NTP 偏差", StatusSkip, "已跳过联网检查"})
	} else {
		r.Checks = append(r.Checks, checkNTP(timeout))
	}

	r.Checks = append(r.Checks, checkSystemDNS())
	r.Checks = append(r.Checks, checkIPv6())

	if opt.SkipNetwork {
		r.Checks = append(r.Checks, Check{"出口", "出口 IP", StatusSkip, "已跳过联网检查"})
		if !opt.SkipWebRTC {
			r.Checks = append(r.Checks, Check{"出口", "WebRTC 泄露", StatusSkip, "已跳过联网检查"})
		}
	} else {
		exitChecks, exitIP := checkExit(ctx, timeout, opt.ExpectRegion)
		r.Checks = append(r.Checks, exitChecks...)
		if !opt.SkipWebRTC {
			r.Checks = append(r.Checks, checkWebRTC(ctx, timeout, exitIP))
		}
	}

	for _, c := range r.Checks {
		if c.Status == StatusFail {
			r.ExitCode = 1
		}
	}
	return r
}

// ---------- 配置层 ----------

func checkConfig(text string) []Check { return checkConfigAs(text, "配置") }

// checkConfigAs 自动识别客户端内核并做对应检查。
func checkConfigAs(text, area string) []Check {
	format := detectFormat(text)
	var checks []Check
	switch format {
	case "clash":
		var doc map[string]any
		if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
			return []Check{{area, "解析", StatusFail, "YAML 解析失败：" + err.Error()}}
		}
		checks = checkClash(doc)
	case "singbox":
		var doc map[string]any
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			return []Check{{area, "解析", StatusFail, "JSON 解析失败：" + err.Error()}}
		}
		checks = checkSingbox(doc)
	case "surge":
		checks = checkSurgeLike(text, false)
	case "surfboard":
		checks = checkSurgeLike(text, true)
	case "quanx":
		checks = checkQuanX(text)
	case "loon":
		checks = checkLoon(text)
	case "nodes":
		checks = []Check{{area, "配置类型", StatusSkip, "这是纯节点列表，不含分流/ DNS 配置；请用配置格式生成后再自检"}}
	default:
		return []Check{{area, "解析", StatusFail, "无法识别的配置格式（支持 Clash YAML / sing-box JSON / Surge / QuantumultX / Loon / Surfboard）"}}
	}
	for i := range checks {
		checks[i].Area = area
	}
	return checks
}

// detectFormat 按特征识别客户端内核。
func detectFormat(text string) string {
	trimmed := strings.TrimSpace(text)
	if strings.HasPrefix(trimmed, "{") {
		if strings.Contains(trimmed, "\"outbounds\"") || strings.Contains(trimmed, "\"route\"") {
			return "singbox"
		}
		return ""
	}
	low := text
	// INI 风格（Surge / Loon / QuanX / Surfboard）先判，避免配置里的 URL 被当成节点列表。
	switch {
	case strings.Contains(low, "[server_local]") || strings.Contains(low, "[filter_local]"):
		return "quanx"
	case strings.Contains(low, "[General]") && strings.Contains(low, "Shadowsocks") && strings.Contains(low, "[Proxy Group]"):
		return "loon"
	case strings.Contains(low, "#!MANAGED-CONFIG"):
		return "surge"
	case strings.Contains(low, "[Proxy Group]") && strings.Contains(low, " = "):
		return "surfboard"
	}
	if isClashYAML(text) {
		return "clash"
	}
	if strings.Contains(text, "://") {
		return "nodes"
	}
	return ""
}

// isClashYAML 判断是否是 Clash / Mihomo 的 YAML 配置。
// 不能只看 proxies:：自检经常拿到「只有 dns/rules」的片段，也要能识别。
func isClashYAML(text string) bool {
	if strings.Contains(text, "proxies:") || strings.Contains(text, "proxy-groups:") {
		return true
	}
	for _, key := range []string{"\nrules:", "\ndns:", "\nmixed-port:", "\nport:", "\nipv6:", "\nsniffer:"} {
		if strings.Contains(text, key) {
			return true
		}
	}
	trimmed := strings.TrimSpace(text)
	for _, prefix := range []string{"rules:", "dns:", "mixed-port:", "proxies:"} {
		if strings.HasPrefix(trimmed, prefix) {
			return true
		}
	}
	return false
}

func checkClash(doc map[string]any) []Check {
	var out []Check
	add := func(name, status, detail string) { out = append(out, Check{"配置", name, status, detail}) }

	dns, _ := doc["dns"].(map[string]any)
	if dns == nil || !truthy(dns["enable"]) {
		add("DNS 防泄露", StatusFail, "dns.enable 未开启，DNS 可能走本地直连")
	} else {
		ns := toStrings(dns["nameserver"])
		doh := 0
		for _, s := range ns {
			if strings.HasPrefix(s, "https://") || strings.HasPrefix(s, "tls://") || strings.HasPrefix(s, "quic://") {
				doh++
			}
		}
		if doh == 0 {
			add("DNS 防泄露", StatusFail, "nameserver 没有加密 DNS（DoH/DoT）")
		} else if !truthy(dns["respect-rules"]) {
			add("DNS 防泄露", StatusWarn, "未开启 respect-rules，DNS 查询可能绕过分流")
		} else if len(toStrings(dns["proxy-server-nameserver"])) == 0 {
			add("DNS 防泄露", StatusWarn, "未配置 proxy-server-nameserver，节点域名解析可能污染")
		} else {
			add("DNS 防泄露", StatusOK, fmt.Sprintf("加密 DNS %d 个 / respect-rules / proxy-server-nameserver", doh))
		}
	}

	sniffer, _ := doc["sniffer"].(map[string]any)
	if sniffer != nil && truthy(sniffer["enable"]) {
		add("流量嗅探", StatusOK, "已开启（TLS/HTTP/QUIC）")
	} else {
		add("流量嗅探", StatusWarn, "未开启，IP 直连的流量可能落不到域名规则")
	}

	if v, ok := doc["ipv6"]; ok && !truthy(v) {
		add("IPv6", StatusOK, "已禁用，减少 IPv6 泄露面")
	} else {
		add("IPv6", StatusWarn, "未禁用 IPv6")
	}

	rules := toStrings(doc["rules"])
	ntp := false
	for _, r := range rules {
		if strings.HasPrefix(r, "DST-PORT,123,") {
			ntp = true
			break
		}
	}
	if ntp {
		add("NTP 直连", StatusOK, "UDP 123 走 DIRECT")
	} else {
		add("NTP 直连", StatusWarn, "未发现 DST-PORT,123 规则，NTP 可能走代理导致时钟漂移")
	}

	hasMATCH := false
	for _, r := range rules {
		if strings.HasPrefix(r, "MATCH,") || strings.HasPrefix(r, "FINAL,") {
			hasMATCH = true
		}
	}
	if hasMATCH {
		add("兜底规则", StatusOK, "存在 MATCH/FINAL")
	} else {
		add("兜底规则", StatusFail, "缺少 MATCH/FINAL，未命中流量行为不确定")
	}
	return out
}

func checkSingbox(doc map[string]any) []Check {
	var out []Check
	add := func(name, status, detail string) { out = append(out, Check{"配置", name, status, detail}) }

	dns, _ := doc["dns"].(map[string]any)
	if dns == nil {
		add("DNS 防泄露", StatusFail, "缺少 dns 配置")
	} else {
		servers, _ := dns["servers"].([]any)
		proxied := 0
		encrypted := 0
		for _, raw := range servers {
			m, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			addr, _ := m["address"].(string)
			if strings.HasPrefix(addr, "https://") || strings.HasPrefix(addr, "tls://") || strings.HasPrefix(addr, "h3://") {
				encrypted++
			}
			if d, _ := m["detour"].(string); d != "" && !strings.EqualFold(d, "direct") {
				proxied++
			}
		}
		switch {
		case encrypted == 0:
			add("DNS 防泄露", StatusFail, "没有加密 DNS")
		case proxied == 0:
			add("DNS 防泄露", StatusWarn, "DNS 服务器没有 detour 到代理，可能直连泄露")
		default:
			add("DNS 防泄露", StatusOK, fmt.Sprintf("加密 DNS %d 个，%d 个走代理", encrypted, proxied))
		}
		if s, _ := dns["strategy"].(string); s == "ipv4_only" {
			add("IPv6", StatusOK, "dns.strategy=ipv4_only")
		} else {
			add("IPv6", StatusWarn, "未限制为 ipv4_only")
		}
	}

	route, _ := doc["route"].(map[string]any)
	rules, _ := route["rules"].([]any)
	sniff, hijack, ntp := false, false, false
	for _, raw := range rules {
		m, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		if m["action"] == "sniff" {
			sniff = true
		}
		if m["action"] == "hijack-dns" {
			hijack = true
		}
		if p, ok := m["port"].(float64); ok && int(p) == 123 {
			ntp = true
		}
	}
	if sniff && hijack {
		add("流量嗅探", StatusOK, "sniff + hijack-dns")
	} else {
		add("流量嗅探", StatusWarn, "缺少 sniff 或 hijack-dns")
	}
	if ntp {
		add("NTP 直连", StatusOK, "port 123 → direct")
	} else {
		add("NTP 直连", StatusWarn, "未发现 123 端口直连规则")
	}
	if f, _ := route["final"].(string); f != "" && f != "direct" {
		add("兜底规则", StatusOK, "route.final="+f)
	} else {
		add("兜底规则", StatusWarn, "route.final 缺失或为 direct")
	}
	return out
}

// ---------- 本机层 ----------

func checkNTP(timeout time.Duration) Check {
	offset, err := sntpOffset("time.cloudflare.com", timeout)
	if err != nil {
		return Check{"本机", "NTP 偏差", StatusWarn, "查询失败：" + err.Error()}
	}
	ms := offset.Milliseconds()
	switch {
	case ms < 0:
		ms = -ms
	}
	detail := fmt.Sprintf("%+d ms", offset.Milliseconds())
	if ms > 3000 {
		return Check{"本机", "NTP 偏差", StatusFail, detail + "，超过 3s，TLS/VMess 握手可能失败"}
	}
	if ms > 1000 {
		return Check{"本机", "NTP 偏差", StatusWarn, detail + "，建议校准"}
	}
	return Check{"本机", "NTP 偏差", StatusOK, detail}
}

// sntpOffset 用最小 SNTP 客户端估算本机时钟偏差。
func sntpOffset(server string, timeout time.Duration) (time.Duration, error) {
	conn, err := net.DialTimeout("udp", net.JoinHostPort(server, "123"), timeout)
	if err != nil {
		return 0, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	req := make([]byte, 48)
	req[0] = 0x1B // LI=0, VN=3, Mode=3(client)
	t1 := time.Now()
	if _, err := conn.Write(req); err != nil {
		return 0, err
	}
	resp := make([]byte, 48)
	n, err := conn.Read(resp)
	if err != nil {
		return 0, err
	}
	t4 := time.Now()
	if n < 48 {
		return 0, fmt.Errorf("响应长度不足: %d", n)
	}
	secs := binary.BigEndian.Uint32(resp[40:44])
	frac := binary.BigEndian.Uint32(resp[44:48])
	const ntpEpochOffset = 2208988800
	t3 := time.Unix(int64(secs)-ntpEpochOffset, int64(frac)*1e9>>32)
	mid := t1.Add(t4.Sub(t1) / 2)
	return t3.Sub(mid), nil
}

func checkSystemDNS() Check {
	servers, err := systemDNS()
	if err != nil {
		return Check{"本机", "系统 DNS", StatusSkip, "读取失败：" + err.Error()}
	}
	if len(servers) == 0 {
		return Check{"本机", "系统 DNS", StatusSkip, "未读取到 DNS 服务器"}
	}
	plain := 0
	for _, s := range servers {
		if net.ParseIP(s) != nil {
			plain++
		}
	}
	detail := strings.Join(servers, ", ")
	if plain == len(servers) {
		return Check{"本机", "系统 DNS", StatusWarn, detail + "（全部明文，建议系统层也换 DoH）"}
	}
	return Check{"本机", "系统 DNS", StatusOK, detail}
}

func systemDNS() ([]string, error) {
	switch runtime.GOOS {
	case "windows":
		out, err := exec.Command("powershell", "-NoProfile", "-NonInteractive", "-Command",
			"(Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | ForEach-Object { $_.ServerAddresses }) -join ','").Output()
		if err != nil {
			return nil, err
		}
		return splitCSV(string(out)), nil
	case "darwin":
		out, err := exec.Command("scutil", "--dns").Output()
		if err != nil {
			return nil, err
		}
		var servers []string
		for _, line := range strings.Split(string(out), "\n") {
			if i := strings.Index(line, "nameserver["); i >= 0 {
				if j := strings.Index(line, ":"); j > i {
					if ip := net.ParseIP(strings.TrimSpace(line[j+1:])); ip != nil {
						servers = append(servers, ip.String())
					}
				}
			}
		}
		return dedupe(servers), nil
	default:
		b, err := os.ReadFile("/etc/resolv.conf")
		if err != nil {
			return nil, err
		}
		var servers []string
		for _, line := range strings.Split(string(b), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "nameserver" {
				if ip := net.ParseIP(f[1]); ip != nil {
					servers = append(servers, ip.String())
				}
			}
		}
		return dedupe(servers), nil
	}
}

func checkIPv6() Check {
	ifaces, err := net.Interfaces()
	if err != nil {
		return Check{"本机", "IPv6", StatusSkip, "读取网卡失败：" + err.Error()}
	}
	var global []string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok || ipnet.IP.To4() != nil {
				continue
			}
			ip := ipnet.IP
			if ip.IsGlobalUnicast() && !ip.IsPrivate() {
				global = append(global, ip.String())
			}
		}
	}
	if len(global) == 0 {
		return Check{"本机", "IPv6", StatusOK, "无全局 IPv6 地址"}
	}
	return Check{"本机", "IPv6", StatusWarn, "存在全局 IPv6：" + strings.Join(global, ", ") + "，需确认代理覆盖 IPv6"}
}

func checkExit(ctx context.Context, timeout time.Duration, expect string) ([]Check, string) {
	client := &http.Client{Timeout: timeout}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.cloudflare.com/cdn-cgi/trace", nil)
	if err != nil {
		return []Check{{"出口", "出口 IP", StatusSkip, err.Error()}}, ""
	}
	resp, err := client.Do(req)
	if err != nil {
		return []Check{{"出口", "出口 IP", StatusSkip, "查询失败：" + err.Error()}}, ""
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
	info := parseTrace(string(body))
	if info["ip"] == "" {
		return []Check{{"出口", "出口 IP", StatusSkip, "返回内容无法解析"}}, ""
	}
	out := []Check{{"出口", "出口 IP", StatusOK, fmt.Sprintf("%s (%s)", info["ip"], strings.ToUpper(info["loc"]))}}
	exitIP := info["ip"]
	if expect != "" {
		got := strings.ToLower(info["loc"])
		if got == strings.ToLower(expect) {
			out = append(out, Check{"出口", "地区一致性", StatusOK, "与期望一致：" + strings.ToUpper(expect)})
		} else {
			out = append(out, Check{"出口", "地区一致性", StatusWarn,
				fmt.Sprintf("期望 %s，实际 %s（时区/IP 不一致会被 AI 服务标记）", strings.ToUpper(expect), strings.ToUpper(got))})
		}
	}
	return out, exitIP
}

func parseTrace(s string) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(s, "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			out[k] = v
		}
	}
	return out
}

// ---------- 输出 ----------

// Print 以可读表格输出报告。
func (r Report) Print(w io.Writer) {
	area := ""
	for _, c := range r.Checks {
		if c.Area != area {
			area = c.Area
			fmt.Fprintf(w, "\n[%s]\n", area)
		}
		fmt.Fprintf(w, "  %s %-14s %s\n", symbol(c.Status), c.Name, c.Detail)
	}
	fmt.Fprintf(w, "\n")
	ok, warn, fail, skip := 0, 0, 0, 0
	for _, c := range r.Checks {
		switch c.Status {
		case StatusOK:
			ok++
		case StatusWarn:
			warn++
		case StatusFail:
			fail++
		default:
			skip++
		}
	}
	fmt.Fprintf(w, "通过 %d / 关注 %d / 失败 %d / 跳过 %d\n", ok, warn, fail, skip)
	if fail > 0 {
		fmt.Fprintln(w, "结论：存在必须修复的项。")
	} else if warn > 0 {
		fmt.Fprintln(w, "结论：可用，但有需要关注的项。")
	} else {
		fmt.Fprintln(w, "结论：配置与本机环境一致。")
	}
}

func symbol(s string) string {
	switch s {
	case StatusOK:
		return "✓"
	case StatusWarn:
		return "!"
	case StatusFail:
		return "✗"
	default:
		return "-"
	}
}

// ---------- 小工具 ----------

func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		return t == "true" || t == "1"
	case int:
		return t != 0
	case float64:
		return t != 0
	}
	return false
}

func toStrings(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, it := range t {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	case string:
		return []string{t}
	}
	return nil
}

func splitCSV(s string) []string {
	parts := strings.Split(strings.TrimSpace(s), ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return dedupe(out)
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, s := range in {
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
