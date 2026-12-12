package api

import (
	"net/url"
	"testing"

	"subclean/internal/rules"
)

func TestResolveHealthcheck(t *testing.T) {
	cases := []struct{ in, want string }{
		{"", defaultHealthcheck},
		{"default", defaultHealthcheck},
		{"cloudflare", defaultHealthcheck},
		{"google", googleHealthcheck},
		{"gstatic", googleHealthcheck},
		{"cn", cnHealthcheck},
		{"keep", ""},
		{"off", ""},
		{"https://example.com/generate_204", "https://example.com/generate_204"},
		{"http://example.com/204", "http://example.com/204"},
		{"bogus-value", defaultHealthcheck},
	}
	for _, c := range cases {
		if got := ResolveHealthcheck(c.in); got != c.want {
			t.Errorf("ResolveHealthcheck(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestApplyHealthcheckOnlyTouchesProbeGroups(t *testing.T) {
	newPlan := func() *rules.Plan {
		return &rules.Plan{Groups: []rules.Group{
			{Name: "自动选择", Type: "url-test", URL: googleHealthcheck},
			{Name: "节点选择", Type: "select"},
			{Name: "故障转移", Type: "fallback"},
			{Name: "负载均衡", Type: "load-balance"},
		}}
	}

	// 空串 = 保留方案自带地址，一个都不改
	p := newPlan()
	applyHealthcheck(p, "")
	if p.Groups[0].URL != googleHealthcheck || p.Groups[1].URL != "" || p.Groups[2].URL != "" || p.Groups[3].URL != "" {
		t.Fatalf("空地址不应修改任何组: %+v", p.Groups)
	}

	// nil 方案不 panic
	applyHealthcheck(nil, defaultHealthcheck)

	p = newPlan()
	applyHealthcheck(p, defaultHealthcheck)
	for i, name := range []string{"自动选择", "故障转移", "负载均衡"} {
		idx := []int{0, 2, 3}[i]
		if p.Groups[idx].URL != defaultHealthcheck {
			t.Errorf("%s 的测速地址未替换: %q", name, p.Groups[idx].URL)
		}
	}
	if p.Groups[1].URL != "" {
		t.Errorf("select 组不应被写入测速地址: %q", p.Groups[1].URL)
	}
}

func TestParseParamsHealthcheck(t *testing.T) {
	q := url.Values{}
	q.Set("healthcheck", " google ")
	if got := ParseParams(q).Healthcheck; got != "google" {
		t.Fatalf("healthcheck 解析错误: %q", got)
	}
	if got := ParseParams(url.Values{}).Healthcheck; got != "" {
		t.Fatalf("缺省 healthcheck 应为空串，实际 %q", got)
	}
}
