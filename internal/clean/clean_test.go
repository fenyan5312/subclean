package clean

import (
	"testing"

	"subclean/internal/model"
)

func nodes(names ...string) []model.Node {
	out := make([]model.Node, 0, len(names))
	for i, name := range names {
		out = append(out, model.Node{
			Name: name, Type: model.TypeSS, Server: "1.2.3." + string(rune('1'+i)),
			Port: 443, Cipher: "aes-256-gcm", Password: "pw",
		})
	}
	return out
}

func names(ns []model.Node) []string {
	out := make([]string, len(ns))
	for i, n := range ns {
		out[i] = n.Name
	}
	return out
}

func TestFilterInvalidBeforeDedupe(t *testing.T) {
	list := []model.Node{
		{Name: "脏节点", Type: model.TypeSS, Server: "", Port: 443, Cipher: "aes-256-gcm", Password: "pw"},
		{Name: "好节点", Type: model.TypeSS, Server: "1.1.1.1", Port: 443, Cipher: "aes-256-gcm", Password: "pw"},
		{Name: "好节点重复", Type: model.TypeSS, Server: "1.1.1.1", Port: 443, Cipher: "aes-256-gcm", Password: "pw"},
	}
	out, st := Apply(list, Options{Dedupe: true, FilterInvalid: true, UniqueName: true})
	if len(out) != 1 {
		t.Fatalf("去重后应剩 1 个，实际 %d: %v", len(out), names(out))
	}
	if st.DroppedInvalid != 1 || st.Deduped != 1 {
		t.Fatalf("统计不符: %+v", st)
	}
}

func TestIncludeExclude(t *testing.T) {
	list := nodes("香港01", "日本02", "剩余流量", "美国03")
	out, st := Apply(list, Options{
		Include: []string{"香港|日本|美国"}, Exclude: []string{"剩余"},
		Dedupe: true, FilterInvalid: true, UniqueName: true,
	})
	if len(out) != 3 {
		t.Fatalf("应剩 3 个，实际 %v", names(out))
	}
	if st.DroppedInclude != 1 {
		t.Fatalf("包含过滤计数错误: %+v", st)
	}
}

func TestIncludeCountsDropped(t *testing.T) {
	list := nodes("香港01", "日本02")
	_, st := Apply(list, Options{Include: []string{"香港"}, FilterInvalid: true, UniqueName: true})
	if st.DroppedInclude != 1 {
		t.Fatalf("include 丢弃计数错误: %+v", st)
	}
}

func TestRenameWithCapture(t *testing.T) {
	list := nodes("HK-01", "HK-02", "JP-01")
	rules, warns := ParseRename("HK-(\\d+)@🇭🇰 香港 $1")
	if len(warns) != 0 {
		t.Fatalf("解析重命名规则告警: %v", warns)
	}
	out, st := Apply(list, Options{Rename: rules, FilterInvalid: true, UniqueName: true})
	if out[0].Name != "🇭🇰 香港 01" {
		t.Fatalf("重命名失败: %v", names(out))
	}
	if st.Renamed != 2 {
		t.Fatalf("重命名计数错误: %+v", st)
	}
}

func TestRenameLiteralFallback(t *testing.T) {
	rules, warns := ParseRename("香港([@新名")
	if len(warns) == 0 && len(rules) == 0 {
		t.Fatal("非法规则应给出告警或字面量规则")
	}
	rules, _ = ParseRename("香港@🇭🇰 HK")
	out, _ := Apply(nodes("香港01"), Options{Rename: rules, FilterInvalid: true, UniqueName: true})
	if out[0].Name != "🇭🇰 HK01" {
		t.Fatalf("字面量替换失败: %v", names(out))
	}
}

func TestEmojiNotDuplicated(t *testing.T) {
	out, st := Apply(nodes("🇭🇰 香港01", "Japan-Tokyo"), Options{Emoji: true, FilterInvalid: true, UniqueName: true})
	if out[0].Name != "🇭🇰 香港01" {
		t.Fatalf("已有 emoji 不应重复添加: %q", out[0].Name)
	}
	if out[1].Name != "🇯🇵 Japan-Tokyo" {
		t.Fatalf("应补 emoji: %q", out[1].Name)
	}
	if st.EmojiTagged != 1 {
		t.Fatalf("emoji 计数错误: %+v", st)
	}
}

func TestUniqueNames(t *testing.T) {
	out, st := Apply(nodes("同名", "同名", "同名"), Options{FilterInvalid: true, UniqueName: true})
	if out[0].Name != "同名" || out[1].Name != "同名 2" || out[2].Name != "同名 3" {
		t.Fatalf("名称唯一化失败: %v", names(out))
	}
	if st.RenamedUnique != 2 {
		t.Fatalf("唯一化计数错误: %+v", st)
	}
}

func TestNaturalSort(t *testing.T) {
	out, _ := Apply(nodes("节点10", "节点2", "节点1"), Options{Sort: true, FilterInvalid: true, UniqueName: true})
	want := []string{"节点1", "节点2", "节点10"}
	for i := range want {
		if out[i].Name != want[i] {
			t.Fatalf("自然排序错误: %v", names(out))
		}
	}
}

func TestAppendType(t *testing.T) {
	out, _ := Apply(nodes("HK"), Options{AppendType: true, FilterInvalid: true, UniqueName: true})
	if out[0].Name != "HK [SS]" {
		t.Fatalf("协议后缀错误: %q", out[0].Name)
	}
}

func TestSplitFilters(t *testing.T) {
	got := SplitFilters("香港,日本\n美国")
	if len(got) != 3 {
		t.Fatalf("拆分错误: %v", got)
	}
	if got := SplitFilters("香港|日本"); len(got) != 1 {
		t.Fatalf("竖线应保留为正则: %v", got)
	}
}

func TestEmptyInput(t *testing.T) {
	out, st := Apply(nil, Options{FilterInvalid: true, UniqueName: true})
	if len(out) != 0 || st.Kept != 0 {
		t.Fatal("空输入应输出空")
	}
}
