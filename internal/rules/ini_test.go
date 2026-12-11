package rules

import (
	"strings"
	"testing"
)

func TestParseBuiltinINIs(t *testing.T) {
	for _, p := range Presets() {
		content, name, ok := BuiltinINI(p.Key)
		if !ok {
			t.Fatalf("内置方案缺失: %s", p.Key)
		}
		ini, err := ParseINI(content)
		if err != nil {
			t.Fatalf("%s 解析失败: %v", name, err)
		}
		if len(ini.Groups) == 0 {
			t.Fatalf("%s 没有解析出代理组", name)
		}
		if len(ini.RuleSets) == 0 {
			t.Fatalf("%s 没有解析出 ruleset", name)
		}
		for _, g := range ini.Groups {
			if g.Name == "" {
				t.Fatalf("%s 存在空组名", name)
			}
			if g.Type != "select" && g.URL == "" {
				t.Fatalf("%s 组 %s 缺少测速地址", name, g.Name)
			}
		}
	}
}

func TestParseGroupMini(t *testing.T) {
	content, _, _ := BuiltinINI("config/ACL4SSR_Mini.ini")
	ini, err := ParseINI(content)
	if err != nil {
		t.Fatal(err)
	}
	if len(ini.Groups) != 5 {
		t.Fatalf("Mini 应有 5 个组，实际 %d", len(ini.Groups))
	}
	want := map[string][]string{
		"🚀 节点选择": {"[]♻️ 自动选择", "[]DIRECT", ".*"},
		"🎯 全球直连": {"[]DIRECT", "[]🚀 节点选择", "[]♻️ 自动选择"},
		"🛑 全球拦截": {"[]REJECT", "[]DIRECT"},
	}
	for _, g := range ini.Groups {
		if w, ok := want[g.Name]; ok {
			if strings.Join(g.Items, "|") != strings.Join(w, "|") {
				t.Errorf("组 %s items 不符\n got: %v\nwant: %v", g.Name, g.Items, w)
			}
		}
	}
	auto := findGroup(ini.Groups, "♻️ 自动选择")
	if auto == nil {
		t.Fatal("缺少自动选择组")
	}
	if auto.Interval != 300 || auto.Tolerance != 50 {
		t.Errorf("url-test 参数解析错误: interval=%d tolerance=%d", auto.Interval, auto.Tolerance)
	}
	if auto.URL != "http://www.gstatic.com/generate_204" {
		t.Errorf("url 解析错误: %s", auto.URL)
	}
}

func findGroup(gs []Group, name string) *Group {
	for i := range gs {
		if gs[i].Name == name {
			return &gs[i]
		}
	}
	return nil
}

func TestParseInlineRules(t *testing.T) {
	rules := ParseRuleList(strings.Join([]string{
		"# comment",
		"DOMAIN-SUFFIX,google.com",
		"DOMAIN-KEYWORD,google",
		"IP-CIDR,1.2.3.4/32,no-resolve",
		"GEOIP,CN",
		"RULE-SET,foo,bar",
		"",
	}, "\n"))
	if len(rules) != 4 {
		t.Fatalf("应解析 4 条规则，实际 %d: %+v", len(rules), rules)
	}
	if rules[2].Extra != "no-resolve" {
		t.Errorf("no-resolve 丢失")
	}
}
