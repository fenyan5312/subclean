package emit

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"subclean/internal/model"
	"subclean/internal/rules"
)

func demoNodes() []model.Node {
	return []model.Node{
		{Name: "🇭🇰 Demo-HongKong", Type: model.TypeSS, Server: "192.0.2.10", Port: 8388, Cipher: "aes-256-gcm", Password: "demo-password"},
		{Name: "🇯🇵 Demo-Tokyo", Type: model.TypeSS, Server: "198.51.100.20", Port: 8388, Cipher: "aes-256-gcm", Password: "demo-password"},
	}
}

func miniPlan(t *testing.T) *rules.Plan {
	t.Helper()
	content, _, ok := rules.BuiltinINI("config/ACL4SSR_Mini.ini")
	if !ok {
		t.Fatal("缺少内置 Mini 方案")
	}
	ini, err := rules.ParseINI(content)
	if err != nil {
		t.Fatal(err)
	}
	loader := rules.NewLoader(t.TempDir(), nil)
	b := &rules.Builder{Loader: loader}
	plan, err := b.Build(t.Context(), ini)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

func TestResolveGroupsMini(t *testing.T) {
	plan := miniPlan(t)
	groups := resolveGroups(plan.Groups, demoNodes())
	if len(groups) != 5 {
		t.Fatalf("应解析 5 个组，实际 %d", len(groups))
	}
	byName := map[string]resolvedGroup{}
	for _, g := range groups {
		byName[g.Name] = g
	}
	if g := byName["🎯 全球直连"]; strings.Join(g.Members, ",") != "DIRECT,🚀 节点选择,♻️ 自动选择" {
		t.Errorf("全球直连成员错误: %v", g.Members)
	}
	if g := byName["🛑 全球拦截"]; strings.Join(g.Members, ",") != "REJECT,DIRECT" {
		t.Errorf("全球拦截成员错误: %v", g.Members)
	}
	if g := byName["🚀 节点选择"]; len(g.Members) != 4 {
		t.Errorf("节点选择应含 自动选择+DIRECT+2 节点，实际 %v", g.Members)
	}
}

func TestRenderClashYAMLValid(t *testing.T) {
	plan := miniPlan(t)
	out, err := renderClash(demoNodes(), plan, Options{Groups: true, UDP: true})
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Proxies      []map[string]any `yaml:"proxies"`
		ProxyGroups  []map[string]any `yaml:"proxy-groups"`
		Rules        []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("生成的 YAML 无法解析: %v\n%s", err, head(string(out), 800))
	}
	if len(doc.Proxies) != 2 {
		t.Fatalf("proxies 数不符: %d", len(doc.Proxies))
	}
	if len(doc.ProxyGroups) != 5 {
		t.Fatalf("proxy-groups 数不符: %d", len(doc.ProxyGroups))
	}
	if len(doc.Rules) == 0 {
		t.Fatal("rules 为空")
	}
	if last := doc.Rules[len(doc.Rules)-1]; !strings.HasPrefix(last, "MATCH,") {
		t.Fatalf("规则缺少 MATCH 兜底: %q", last)
	}
}

func TestClashEscapesQuotes(t *testing.T) {
	nodes := []model.Node{{
		Name: "it's #a: test", Type: model.TypeSS, Server: "1.2.3.4", Port: 443,
		Cipher: "aes-128-gcm", Password: "p'w#d",
	}}
	out, err := renderClash(nodes, nil, Options{})
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(out, &doc); err != nil {
		t.Fatalf("特殊字符导致 YAML 非法: %v\n%s", err, out)
	}
}

func head(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}
