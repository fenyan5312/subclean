package reach

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestProbeDirect(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer ts.Close()

	res, err := Run(context.Background(), Options{
		Targets: []Target{{ID: "t", Name: "测试", URL: ts.URL}},
		Timeout: 3 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || !res[0].OK || res[0].Status != http.StatusNoContent {
		t.Fatalf("探测结果不符: %+v", res)
	}
	if res[0].MS < 0 {
		t.Fatal("耗时不应为负")
	}
}

func TestProbeErrorRecorded(t *testing.T) {
	res, err := Run(context.Background(), Options{
		Targets: []Target{{ID: "t", Name: "测试", URL: "http://127.0.0.1:1"}},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].OK || res[0].Error == "" {
		t.Fatalf("应记录失败原因: %+v", res[0])
	}
}

func TestTransportValidation(t *testing.T) {
	for _, bad := range []string{"ftp://127.0.0.1:21", "not-a-url", "http://"} {
		if _, err := transportFor(bad, time.Second); err == nil {
			t.Errorf("应拒绝代理地址 %q", bad)
		}
	}
	for _, ok := range []string{"", "http://127.0.0.1:7890", "socks5://127.0.0.1:7891", "socks5h://u:p@127.0.0.1:1080"} {
		if _, err := transportFor(ok, time.Second); err != nil {
			t.Errorf("应接受代理地址 %q: %v", ok, err)
		}
	}
}

func TestTargetsFor(t *testing.T) {
	targets, missing := TargetsFor([]string{"claude", "nope", "x"})
	if len(targets) != 2 || len(missing) != 1 || missing[0] != "nope" {
		t.Fatalf("targets=%v missing=%v", targets, missing)
	}
	if targets[0].Name != "Claude" || targets[1].Name != "X" {
		t.Fatalf("名称解析错误: %+v", targets)
	}
	if len(AllTargets()) < 15 {
		t.Fatalf("内置探测目标过少: %d", len(AllTargets()))
	}
}

func TestSocks5RejectsBadProxy(t *testing.T) {
	// 指向一个不存在的端口，应返回可读错误而不是 panic
	res, err := Run(context.Background(), Options{
		Proxy:   "socks5://127.0.0.1:1",
		Targets: []Target{{ID: "t", Name: "测试", URL: "https://example.com"}},
		Timeout: 2 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res[0].OK || res[0].Error == "" {
		t.Fatalf("应失败: %+v", res[0])
	}
}
