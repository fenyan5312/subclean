package rules

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"subclean/internal/fetch"
)

type brokenTransport struct{}

func (brokenTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("network disabled in test")
}

func offlineFetcher() *fetch.Fetcher {
	return &fetch.Fetcher{
		Client:      &http.Client{Transport: brokenTransport{}, Timeout: time.Second},
		Concurrency: 1,
		MaxBody:     1 << 20,
		UA:          "test",
	}
}

func TestLoaderEmbeddedLocalPath(t *testing.T) {
	l := NewLoader(t.TempDir(), offlineFetcher())
	got, err := l.Load(context.Background(), "rules/ACL4SSR/Clash/Telegram.list")
	if err != nil {
		t.Fatal(err)
	}
	if got.Origin != "embed" {
		t.Fatalf("应命中内置，实际 %q", got.Origin)
	}
	if len(ParseRuleList(got.Text)) == 0 {
		t.Fatal("内置规则集为空")
	}
}

func TestLoaderEmbeddedFallbackOnNetworkFailure(t *testing.T) {
	l := NewLoader(t.TempDir(), offlineFetcher())
	src := "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/Telegram.list"
	got, err := l.Load(context.Background(), src)
	if err != nil {
		t.Fatalf("断网时应回落到内置快照: %v", err)
	}
	if got.Origin != "embed" || !got.Stale {
		t.Fatalf("origin=%q stale=%v，期望 embed+stale", got.Origin, got.Stale)
	}
}

func TestLoaderExpiredDiskCacheIsStale(t *testing.T) {
	dir := t.TempDir()
	src := "https://example.invalid/rules.list"
	p := filepath.Join(dir, cacheKey(src)+".list")
	if err := os.WriteFile(p, []byte("DOMAIN-SUFFIX,old.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(p, old, old); err != nil {
		t.Fatal(err)
	}
	l := NewLoader(dir, offlineFetcher())
	got, err := l.Load(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if !got.Stale || got.Origin != "cache" {
		t.Fatalf("过期缓存应标记 stale: origin=%q stale=%v", got.Origin, got.Stale)
	}
	if !strings.Contains(got.Text, "old.example.com") {
		t.Fatal("缓存内容未返回")
	}
}

func TestLoaderNoCacheNoEmbedFails(t *testing.T) {
	l := NewLoader(t.TempDir(), offlineFetcher())
	_, err := l.Load(context.Background(), "https://example.invalid/rules.list")
	if err == nil {
		t.Fatal("无网络无缓存应报错")
	}
}

func TestLoaderFreshDiskCacheUsed(t *testing.T) {
	dir := t.TempDir()
	src := "https://example.invalid/fresh.list"
	p := filepath.Join(dir, cacheKey(src)+".list")
	if err := os.WriteFile(p, []byte("DOMAIN,new.example.com\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l := NewLoader(dir, offlineFetcher())
	got, err := l.Load(context.Background(), src)
	if err != nil {
		t.Fatal(err)
	}
	if got.Stale || got.Origin != "cache" {
		t.Fatalf("新鲜缓存不应 stale: origin=%q stale=%v", got.Origin, got.Stale)
	}
}

func TestBuildPlanWarnsOnMissingSource(t *testing.T) {
	ini := &INI{
		RuleSets: []RuleSet{
			{Group: "🚀 节点选择", Source: "https://example.invalid/missing.list"},
			{Group: "🐟 漏网之鱼", Source: "[]FINAL"},
		},
		Groups: []Group{
			{Name: "🚀 节点选择", Type: "select", Items: []string{".*"}},
			{Name: "🐟 漏网之鱼", Type: "select", Items: []string{"[]🚀 节点选择"}},
		},
	}
	b := &Builder{Loader: NewLoader(t.TempDir(), offlineFetcher())}
	plan, err := b.Build(context.Background(), ini)
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Warnings) == 0 {
		t.Fatal("缺少规则集应有 warning")
	}
	if len(plan.Rules) != 1 || plan.Rules[0].Type != "MATCH" {
		t.Fatalf("应只剩兜底规则: %+v", plan.Rules)
	}
}

func TestBuildPlanAddsFinal(t *testing.T) {
	content, _, _ := BuiltinINI("config/ACL4SSR_Mini.ini")
	ini, err := ParseINI(content)
	if err != nil {
		t.Fatal(err)
	}
	b := &Builder{Loader: NewLoader(t.TempDir(), offlineFetcher())}
	plan, err := b.Build(context.Background(), ini)
	if err != nil {
		t.Fatal(err)
	}
	if plan.Rules[len(plan.Rules)-1].Type != "MATCH" {
		t.Fatalf("最后一条应为 MATCH: %+v", plan.Rules[len(plan.Rules)-1])
	}
	if plan.Stale {
		t.Fatal("内置方案不应 stale")
	}
}
