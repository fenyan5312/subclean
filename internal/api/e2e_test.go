package api

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"subclean/internal/fetch"
	"subclean/internal/rules"

	"gopkg.in/yaml.v3"
)

const (
	ssHK = "ss://YWVzLTI1Ni1nY206ZGVtby1wYXNzd29yZA@192.0.2.10:8388#香港01"
	ssJP = "ss://YWVzLTI1Ni1nY206ZGVtby1wYXNzd29yZA@198.51.100.20:8388#日本02"
	ssVM = "vmess://eyJ2IjoiMiIsInBzIjoi6aaZ5rivVk0iLCJhZGQiOiIyMDMuMC4xMTMuNyIsInBvcnQiOiI0NDMiLCJpZCI6IjExMTExMTExLTIyMjItMzMzMy00NDQ0LTU1NTU1NTU1NTU1NSIsImFpZCI6IjAiLCJzY3kiOiJhdXRvIiwibmV0Ijoid3MiLCJ0eXBlIjoibm9uZSIsImhvc3QiOiJ2bS5leGFtcGxlLmNvbSIsInBhdGgiOiIvd3MiLCJ0bHMiOiJ0bHMiLCJzbmkiOiJ2bS5leGFtcGxlLmNvbSJ9"
)

func fakeSubServer(t *testing.T) *httptest.Server {
	t.Helper()
	plain := strings.Join([]string{ssHK, ssJP, ssVM}, "\n")
	clash := `
proxies:
  - name: "香港-Clash"
    type: ss
    server: 192.0.2.11
    port: 8388
    cipher: aes-256-gcm
    password: demo-password
`
	mux := http.NewServeMux()
	mux.HandleFunc("/base64", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(plain))))
	})
	mux.HandleFunc("/plain", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(plain))
	})
	mux.HandleFunc("/clash", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(clash))
	})
	mux.HandleFunc("/fail", func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "boom", http.StatusInternalServerError)
	})
	return httptest.NewServer(mux)
}

func newApp(t *testing.T) (*Server, *httptest.Server) {
	t.Helper()
	srv, err := New("subclean test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts
}

func post(t *testing.T, url string, body any) (*http.Response, []byte) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			t.Fatal(err)
		}
	}
	resp, err := http.Post(url, "application/json", &buf)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func get(t *testing.T, url string) (*http.Response, []byte) {
	t.Helper()
	client := &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := client.Get(url)
	if err != nil {
		t.Fatalf("请求失败: %v", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp, data
}

func TestHealth(t *testing.T) {
	_, ts := newApp(t)
	resp, body := get(t, ts.URL+"/api/health")
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var h map[string]any
	if err := json.Unmarshal(body, &h); err != nil {
		t.Fatalf("非法 JSON: %v", err)
	}
	if h["ok"] != true {
		t.Fatalf("ok 不为 true: %v", h)
	}
	engine, _ := h["engine"].(map[string]any)
	if engine == nil || engine["version"] == "" {
		t.Fatalf("engine 信息缺失: %v", h)
	}
}

func TestConvertClash(t *testing.T) {
	sub := fakeSubServer(t)
	defer sub.Close()
	_, ts := newApp(t)

	// 关掉硬化与服务分流，单独验证基础方案的分组行为
	resp, body := post(t, ts.URL+"/api/convert", map[string]any{
		"target":   "clash-verge",
		"url":      sub.URL + "/base64",
		"config":   "config/ACL4SSR_Mini.ini",
		"emoji":    true,
		"udp":      true,
		"services": "off",
		"dns":      false, "fakeip": false, "sniff": false, "noipv6": false, "ntp": false, "fp": false,
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var doc struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
		Rules       []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("YAML 非法: %v", err)
	}
	if len(doc.Proxies) != 3 {
		t.Fatalf("proxies=%d 期望 3", len(doc.Proxies))
	}
	if len(doc.ProxyGroups) != 5 {
		t.Fatalf("proxy-groups=%d 期望 5", len(doc.ProxyGroups))
	}
	if len(doc.Rules) < 10 {
		t.Fatalf("rules 过少: %d", len(doc.Rules))
	}
	var stats map[string]any
	if err := json.Unmarshal([]byte(resp.Header.Get("x-subclean-stats")), &stats); err != nil {
		t.Fatalf("stats 头非法: %v (%q)", err, resp.Header.Get("x-subclean-stats"))
	}
	if stats["final"].(float64) != 3 {
		t.Fatalf("stats.final=%v 期望 3", stats["final"])
	}
}

func TestConvertSingbox(t *testing.T) {
	sub := fakeSubServer(t)
	defer sub.Close()
	_, ts := newApp(t)

	resp, body := post(t, ts.URL+"/api/convert", map[string]any{
		"target": "singbox",
		"url":    sub.URL + "/base64",
		"config": "config/ACL4SSR_Mini.ini",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var cfg map[string]any
	if err := json.Unmarshal(body, &cfg); err != nil {
		t.Fatalf("JSON 非法: %v", err)
	}
	outs, _ := cfg["outbounds"].([]any)
	if len(outs) < 4 {
		t.Fatalf("outbounds 过少: %d", len(outs))
	}
}

func TestConvertMixedAndList(t *testing.T) {
	sub := fakeSubServer(t)
	defer sub.Close()
	_, ts := newApp(t)

	resp, body := post(t, ts.URL+"/api/convert", map[string]any{
		"target": "mixed",
		"url":    sub.URL + "/plain",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(body))
	if err != nil {
		t.Fatalf("mixed 输出不是 base64: %v", err)
	}
	if c := strings.Count(strings.TrimSpace(string(decoded)), "\n"); c != 2 {
		t.Fatalf("应输出 3 行节点，实际 %d 行:\n%s", c+1, decoded)
	}

	resp2, body2 := post(t, ts.URL+"/api/convert", map[string]any{
		"target": "mixed", "url": sub.URL + "/plain", "list": true,
	})
	if resp2.StatusCode != 200 {
		t.Fatalf("list status=%d", resp2.StatusCode)
	}
	if !strings.HasPrefix(string(body2), "ss://") {
		t.Fatalf("list=true 应输出明文: %.80s", body2)
	}
}

func TestCleanFilters(t *testing.T) {
	sub := fakeSubServer(t)
	defer sub.Close()
	_, ts := newApp(t)

	resp, body := post(t, ts.URL+"/api/convert", map[string]any{
		"target":  "mixed",
		"url":     sub.URL + "/plain",
		"list":    true,
		"include": "香港",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if strings.Contains(string(body), "日本") {
		t.Fatalf("include 失效:\n%s", body)
	}
	stats := resp.Header.Get("x-subclean-stats")
	if !strings.Contains(stats, `"dropped_include":1`) {
		t.Fatalf("include 统计错误: %s", stats)
	}

	resp2, body2 := post(t, ts.URL+"/api/convert", map[string]any{
		"target": "mixed", "url": sub.URL + "/plain", "list": true,
		"rename": "香港@HK`日本@JP", "emoji": true,
	})
	if resp2.StatusCode != 200 {
		t.Fatalf("rename status=%d", resp2.StatusCode)
	}
	if !strings.Contains(string(body2), "HK01") || !strings.Contains(string(body2), "JP02") {
		t.Fatalf("重命名失效:\n%s", body2)
	}
}

func TestValidationErrors(t *testing.T) {
	_, ts := newApp(t)

	cases := []struct {
		name   string
		params map[string]any
		status int
		msg    string
	}{
		{"无来源", map[string]any{"target": "clash"}, 400, "请先添加订阅链接"},
		{"未知格式", map[string]any{"target": "nope", "url": ssHK}, 400, "请选择支持的客户端格式"},
		{"非法来源", map[string]any{"target": "clash", "url": "ftp://x/y"}, 400, "请填写有效的订阅 URL"},
		{"非法规则", map[string]any{"target": "clash", "url": ssHK, "config": "config/nope.ini"}, 400, "请选择内置规则"},
		{"协议不兼容", map[string]any{"target": "v2ray", "url": ssHK}, 422, "没有可用节点"},
		{"全部失败", map[string]any{"target": "clash", "url": "http://127.0.0.1:1/sub"}, 502, "订阅拉取失败"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			resp, body := post(t, ts.URL+"/api/convert", c.params)
			if resp.StatusCode != c.status {
				t.Fatalf("status=%d 期望 %d: %s", resp.StatusCode, c.status, body)
			}
			var e map[string]string
			_ = json.Unmarshal(body, &e)
			if !strings.Contains(e["error"], c.msg) {
				t.Fatalf("错误文案不符: %q 应包含 %q", e["error"], c.msg)
			}
		})
	}
}

func TestShortenFlow(t *testing.T) {
	_, ts := newApp(t)
	target := ts.URL + "/sub?target=clash&url=" + ssHK

	resp, body := post(t, ts.URL+"/api/shorten", map[string]any{"url": target})
	if resp.StatusCode != 201 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var out map[string]string
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatal(err)
	}
	if out["id"] == "" || !strings.Contains(out["url"], "/s/"+out["id"]) {
		t.Fatalf("返回字段错误: %v", out)
	}

	redirect, _ := get(t, out["url"])
	if redirect.StatusCode != http.StatusFound {
		t.Fatalf("短链应 302，实际 %d", redirect.StatusCode)
	}
	loc := redirect.Header.Get("Location")
	if unescaped, err := url.PathUnescape(loc); err != nil || unescaped != target {
		t.Fatalf("跳转目标错误: %q", loc)
	}

	if r2, _ := get(t, ts.URL+"/s/does-not-exist"); r2.StatusCode != 404 {
		t.Fatalf("不存在的短链应 404，实际 %d", r2.StatusCode)
	}
	if r3, _ := post(t, ts.URL+"/api/shorten", map[string]any{"url": "javascript:alert(1)"}); r3.StatusCode != 400 {
		t.Fatalf("非法协议应 400，实际 %d", r3.StatusCode)
	}
}

func TestConfigUploadAndUse(t *testing.T) {
	sub := fakeSubServer(t)
	defer sub.Close()
	_, ts := newApp(t)

	ini := "[custom]\nruleset=🎯 全球直连,rules/ACL4SSR/Clash/ChinaDomain.list\n" +
		"ruleset=🚀 节点选择,[]GEOIP,CN\nruleset=🐟 漏网之鱼,[]FINAL\n" +
		"custom_proxy_group=🚀 节点选择`select`.*\n" +
		"custom_proxy_group=🎯 全球直连`select`[]DIRECT`[]🚀 节点选择\n" +
		"custom_proxy_group=🐟 漏网之鱼`select`[]🚀 节点选择`[]DIRECT\n"
	resp, body := post(t, ts.URL+"/api/config", map[string]any{"content": ini})
	if resp.StatusCode != 201 {
		t.Fatalf("上传失败 status=%d body=%s", resp.StatusCode, body)
	}
	var up map[string]string
	_ = json.Unmarshal(body, &up)

	_, rawBody := get(t, up["url"])
	if string(rawBody) != ini {
		t.Fatalf("上传内容回读不一致")
	}

	resp2, body2 := post(t, ts.URL+"/api/convert", map[string]any{
		"target": "clash", "url": sub.URL + "/base64", "config": up["url"],
	})
	if resp2.StatusCode != 200 {
		t.Fatalf("用上传配置转换失败 status=%d body=%s", resp2.StatusCode, body2)
	}
	if !strings.Contains(string(body2), "🎯 全球直连") {
		t.Fatalf("自定义组未生效")
	}

	// 超限
	huge := strings.Repeat("a", 512*1024+10)
	if r3, _ := post(t, ts.URL+"/api/config", map[string]any{"content": huge}); r3.StatusCode != 400 {
		t.Fatalf("超限应 400，实际 %d", r3.StatusCode)
	}
}

// TestOfflineRuleFallback 断网时在线方案回落到内置快照，带 stale 响应头。
func TestOfflineRuleFallback(t *testing.T) {
	srv, err := New("subclean test", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv.Fetcher = offlineFetcherForTest()
	srv.Loader = rules.NewLoader(t.TempDir(), srv.Fetcher)
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()

	resp, body := post(t, ts.URL+"/api/convert", map[string]any{
		"target": "clash",
		"url":    ssHK + "|" + ssJP,
		"config": "config/ACL4SSR_Online_Full.ini",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	if got := resp.Header.Get("x-subclean-rule-cache"); got != "stale" {
		t.Fatalf("应标记 stale，实际 %q", got)
	}
	if !strings.Contains(string(body), "proxy-groups:") || !strings.Contains(string(body), "rules:") {
		t.Fatal("stale 回落后仍应产出完整配置")
	}
}

func TestRuleSourceEndpoint(t *testing.T) {
	_, ts := newApp(t)
	resp, body := get(t, ts.URL+"/rules/source?src="+urlEscape("rules/ACL4SSR/Clash/Telegram.list"))
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	var out struct {
		Version int              `json:"version"`
		Rules   []map[string]any `json:"rules"`
	}
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("JSON 非法: %v", err)
	}
	if out.Version != 1 || len(out.Rules) == 0 {
		t.Fatalf("规则集为空: %+v", out)
	}
	hasSuffix := false
	for _, r := range out.Rules {
		if _, ok := r["domain_suffix"]; ok {
			hasSuffix = true
		}
	}
	if !hasSuffix {
		t.Fatalf("Telegram.list 应包含 domain_suffix")
	}
}

func TestStaticPage(t *testing.T) {
	_, ts := newApp(t)
	resp, body := get(t, ts.URL+"/")
	if resp.StatusCode != 200 || !strings.Contains(string(body), "订阅清洗台") {
		t.Fatalf("首页异常: %d", resp.StatusCode)
	}
	for _, p := range []string{"/app.js", "/style.css", "/favicon.svg"} {
		if r, _ := get(t, ts.URL+p); r.StatusCode != 200 {
			t.Fatalf("静态资源 %s 不可用: %d", p, r.StatusCode)
		}
	}
	if r, _ := get(t, ts.URL+"/api/presets"); r.StatusCode != 200 {
		t.Fatalf("/api/presets 不可用")
	}
	if r, _ := get(t, ts.URL+"/api/targets"); r.StatusCode != 200 {
		t.Fatalf("/api/targets 不可用")
	}
}

func urlEscape(s string) string {
	r := strings.NewReplacer("/", "%2F", ":", "%3A", " ", "%20")
	return r.Replace(s)
}

// ---------- 离线测试辅助 ----------

type offlineTransport struct{}

func (offlineTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network disabled in test")
}

func offlineFetcherForTest() *fetch.Fetcher {
	return &fetch.Fetcher{
		Client:      &http.Client{Transport: offlineTransport{}, Timeout: time.Second},
		Concurrency: 2,
		MaxBody:     1 << 20,
		UA:          "subclean-test",
	}
}

// TestHardeningAndServiceEgress 验证默认硬化项与按服务锁定出口。
func TestHardeningAndServiceEgress(t *testing.T) {
	sub := fakeSubServer(t)
	defer sub.Close()
	_, ts := newApp(t)

	resp, body := post(t, ts.URL+"/api/convert", map[string]any{
		"target":        "clash-verge",
		"url":           sub.URL + "/plain",
		"config":        "config/ACL4SSR_Mini.ini",
		"emoji":         true,
		"egress.claude": "jp",
		"egress.x":      "direct",
	})
	if resp.StatusCode != 200 {
		t.Fatalf("status=%d body=%s", resp.StatusCode, body)
	}
	s := string(body)
	for _, want := range []string{
		"sniffer:", "respect-rules: true", "ipv6: false",
		"proxy-server-nameserver", "DST-PORT,123,DIRECT",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("缺少硬化配置: %s", want)
		}
	}

	var doc map[string]any
	if err := yaml.Unmarshal(body, &doc); err != nil {
		t.Fatalf("YAML 非法: %v", err)
	}
	groups, _ := doc["proxy-groups"].([]any)
	if g := findYAMLGroup(groups, "🤖 Claude"); g == nil {
		t.Fatal("缺少 Claude 服务组")
	} else if members := toStrings(g["proxies"]); len(members) == 0 || members[0] != "🇯🇵 日本" {
		t.Fatalf("Claude 默认出口应为日本，实际 %v", members)
	}
	if findYAMLGroup(groups, "🇺🇸 美国") != nil {
		t.Fatal("没有美国节点时不应生成美国组")
	}
	if findYAMLGroup(groups, "🐦 X") != nil {
		t.Fatal("egress=direct 的服务不应建组")
	}

	rules := toStrings(doc["rules"])
	if !hasYAMLRule(rules, "DOMAIN-SUFFIX,claude.ai,🤖 Claude") {
		t.Errorf("缺少 Claude 分流规则")
	}
	if !hasYAMLRule(rules, "DOMAIN-SUFFIX,x.com,DIRECT") {
		t.Errorf("egress=direct 的规则应指向 DIRECT")
	}
}

func findYAMLGroup(groups []any, name string) map[string]any {
	for _, g := range groups {
		m, ok := g.(map[string]any)
		if !ok {
			continue
		}
		if m["name"] == name {
			return m
		}
	}
	return nil
}

func toStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, it := range arr {
		if s, ok := it.(string); ok {
			out = append(out, s)
		}
	}
	return out
}

func hasYAMLRule(rules []string, want string) bool {
	for _, r := range rules {
		if r == want {
			return true
		}
	}
	return false
}
