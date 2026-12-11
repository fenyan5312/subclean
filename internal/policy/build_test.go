package policy

import (
	"strings"
	"testing"

	"subclean/internal/model"
)

func nodes(names ...string) []model.Node {
	out := make([]model.Node, 0, len(names))
	for i, n := range names {
		out = append(out, model.Node{
			Name: n, Type: model.TypeSS, Server: "192.0.2." + string(rune('1'+i)),
			Port: 443, Cipher: "aes-256-gcm", Password: "pw",
		})
	}
	return out
}

func groupByName(groups []Group, name string) *Group {
	for i := range groups {
		if groups[i].Name == name {
			return &groups[i]
		}
	}
	return nil
}

// 官方列表：台湾可用，香港/澳门不可用。
func TestClaudeOfficialRegions(t *testing.T) {
	claude, ok := ByID("claude")
	if !ok {
		t.Fatal("缺少 claude")
	}
	if !claude.SupportsRegion("tw") {
		t.Error("Claude 应支持台湾（官方列表内）")
	}
	for _, code := range []string{"hk", "mo", "cn", "ru", "by"} {
		if claude.SupportsRegion(code) {
			t.Errorf("Claude 不应支持 %s（官方列表外）", code)
		}
	}
	if claude.RegionSource == "" || claude.RegionChecked == "" {
		t.Error("Claude 缺少禁选依据来源/核对日期")
	}
}

func TestChatGPTAndGeminiRegions(t *testing.T) {
	chatgpt, _ := ByID("chatgpt")
	if chatgpt.SupportsRegion("hk") || !chatgpt.SupportsRegion("tw") {
		t.Error("ChatGPT：台湾应可用、香港应禁选")
	}
	if chatgpt.RegionSource == "" {
		t.Error("ChatGPT 缺少官方来源")
	}

	gemini, _ := ByID("gemini")
	if !gemini.SupportsRegion("hk") || !gemini.SupportsRegion("tw") || !gemini.SupportsRegion("mo") {
		t.Error("Gemini 官方列表内港澳台均可用")
	}
	if gemini.SupportsRegion("cn") || gemini.SupportsRegion("ru") || gemini.SupportsRegion("by") {
		t.Error("Gemini：中国大陆（仅 Workspace）/俄/白俄应禁选")
	}
}

// 没有官方清单的服务不得设置禁选。
func TestUnverifiedServicesHaveNoBan(t *testing.T) {
	for _, id := range []string{"perplexity", "copilot", "tiktok", "amazon", "ozon", "shopee", "tiktokshop"} {
		svc, ok := ByID(id)
		if !ok {
			t.Fatalf("缺少服务 %s", id)
		}
		if len(svc.Regions) != 0 || len(svc.Exclude) != 0 {
			t.Errorf("%s 未取得官方清单，不应设置地区禁选（regions=%v exclude=%v）", id, svc.Regions, svc.Exclude)
		}
	}
}

// 禁选地区回退：只有香港/日本节点时，Claude 指定香港应回退到日本并告警。
func TestBannedEgressFallsBack(t *testing.T) {
	res := Build(nodes("香港01", "日本02"), Config{
		Enabled: []string{"claude"},
		Egress:  map[string]string{"claude": "hk"},
	})
	g := groupByName(res.Groups, "🤖 Claude")
	if g == nil {
		t.Fatal("缺少 Claude 组")
	}
	if len(g.Members) == 0 || g.Members[0] != "🇯🇵 日本" {
		t.Fatalf("应回退到日本，实际 %v", g.Members)
	}
	found := false
	for _, w := range res.Warnings {
		if strings.Contains(w, "禁选地区") {
			found = true
		}
	}
	if !found {
		t.Fatalf("缺少禁选告警: %v", res.Warnings)
	}
	for _, member := range g.Members {
		if member == "🇭🇰 香港" {
			t.Fatal("香港节点不应进入 Claude 组")
		}
	}
}

func TestCategoryGrouping(t *testing.T) {
	grouped := Grouped()
	names := make([]string, 0, len(grouped))
	for _, c := range grouped {
		names = append(names, c.Name)
		for _, sub := range c.Subs {
			if len(sub.Services) == 0 {
				t.Errorf("%s/%s 没有服务", c.Name, sub.Name)
			}
		}
	}
	if strings.Join(names, ",") != "AI,社媒,即时通讯,电商" {
		t.Fatalf("一级分类不符: %v", names)
	}

	// 二级分类存在性
	has := map[string]bool{}
	for _, c := range grouped {
		for _, sub := range c.Subs {
			has[c.Name+"/"+sub.Name] = true
		}
	}
	for _, want := range []string{"AI/对话助手", "AI/开发工具", "社媒/短视频", "即时通讯/即时通讯", "电商/跨境平台", "电商/支付"} {
		if !has[want] {
			t.Errorf("缺少二级分类 %s", want)
		}
	}
}

func TestDefaultEnabledAllServices(t *testing.T) {
	if len(DefaultEnabled) != len(Services) {
		t.Fatalf("默认启用数=%d，服务总数=%d", len(DefaultEnabled), len(Services))
	}
	for _, s := range Services {
		found := false
		for _, id := range DefaultEnabled {
			if id == s.ID {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("默认启用缺少服务 %s", s.ID)
		}
	}
}

func TestInstantMessagingIsTopLevel(t *testing.T) {
	for _, id := range []string{"telegram", "whatsapp"} {
		svc, ok := ByID(id)
		if !ok {
			t.Fatalf("缺少服务 %s", id)
		}
		if svc.Category != CategoryIM {
			t.Errorf("%s 应属于 %s，实际 %s", id, CategoryIM, svc.Category)
		}
	}
}

func TestRulesSortedBySpecificity(t *testing.T) {
	res := Build(nodes("日本02"), Config{Enabled: []string{"tiktok", "tiktokshop"}})
	var shopIdx, tiktokIdx = -1, -1
	for i, r := range res.Rules {
		if r.Payload == "shop.tiktok.com" {
			shopIdx = i
		}
		if r.Payload == "tiktok.com" {
			tiktokIdx = i
		}
	}
	if shopIdx < 0 || tiktokIdx < 0 {
		t.Fatalf("缺少规则: %+v", res.Rules)
	}
	if shopIdx > tiktokIdx {
		t.Fatal("更具体的 shop.tiktok.com 应排在 tiktok.com 之前")
	}
}

func TestNoNodeServiceSkipped(t *testing.T) {
	res := Build(nodes("日本02"), Config{Enabled: []string{"claude", "ozon"}})
	// ozon 不禁选，但有日本节点即可成组；claude 只有日本也可成组
	if groupByName(res.Groups, "🤖 Claude") == nil {
		t.Fatal("Claude 应有可用组")
	}
}

func TestEnabledOff(t *testing.T) {
	res := Build(nodes("日本02"), Config{Enabled: []string{"off"}})
	if len(res.Groups) != 0 || len(res.Rules) != 0 {
		t.Fatal("services=off 不应生成任何组或规则")
	}
}
