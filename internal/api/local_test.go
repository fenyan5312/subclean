package api

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestNormalizeSource(t *testing.T) {
	cases := []struct{ in, want string }{
		// 没写协议的本地地址要自动补 http://
		{"127.0.0.1:25500/sub?token=abc", "http://127.0.0.1:25500/sub?token=abc"},
		{"localhost:8080/sub", "http://localhost:8080/sub"},
		{"192.168.1.30:9000/api/v1/client/subscribe?token=x", "http://192.168.1.30:9000/api/v1/client/subscribe?token=x"},
		{"sub.example.com:8443/sub", "http://sub.example.com:8443/sub"},
		// 已带协议的原样保留
		{"https://example.com/sub", "https://example.com/sub"},
		{"http://127.0.0.1:8080/sub", "http://127.0.0.1:8080/sub"},
		{"file:///C:/subs/list.txt", "file:///C:/subs/list.txt"},
		// 节点直链不动
		{"ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK", "ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK"},
		{"vmess://eyJ2IjoiMiJ9", "vmess://eyJ2IjoiMiJ9"},
		// Windows / Unix 绝对路径转 file://
		{`C:\subs\list.txt`, "file:///C:/subs/list.txt"},
		{`D:/subs/list.txt`, "file:///D:/subs/list.txt"},
		{"/home/me/subs.txt", "file:///home/me/subs.txt"},
	}
	for _, c := range cases {
		if got := NormalizeSource(c.in); got != c.want {
			t.Errorf("NormalizeSource(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestExtractSubscriptionList(t *testing.T) {
	list := []byte("# 我的本地订阅清单\nhttp://127.0.0.1:25500/sub?token=a\nhttps://example.com/sub?token=b\n\n")
	got := ExtractSubscriptionList(list)
	want := []string{"http://127.0.0.1:25500/sub?token=a", "https://example.com/sub?token=b"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("清单解析错误: %#v", got)
	}

	// 节点列表不是订阅清单
	nodes := []byte("ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388#HK\ntrojan://p@h:443#US\n")
	if got := ExtractSubscriptionList(nodes); got != nil {
		t.Fatalf("节点列表被误判成订阅清单: %#v", got)
	}

	// 混排（URL + 节点）不算清单
	mixed := []byte("http://127.0.0.1:25500/sub?token=a\nss://x@1.2.3.4:8388#HK\n")
	if got := ExtractSubscriptionList(mixed); got != nil {
		t.Fatalf("混排内容被误判成订阅清单: %#v", got)
	}

	// 空内容不算清单
	if got := ExtractSubscriptionList([]byte("   \n\n")); got != nil {
		t.Fatalf("空内容被误判成订阅清单: %#v", got)
	}
}

func TestReadLocalSource(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "subs.txt")
	if err := os.WriteFile(path, []byte("ss://x@1.2.3.4:8388#HK\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	body, gotPath, err := ReadLocalSource("file:///"+filepath.ToSlash(path), 1<<20)
	if err != nil {
		t.Fatalf("读取失败: %v", err)
	}
	if string(body) != "ss://x@1.2.3.4:8388#HK\n" {
		t.Fatalf("内容不对: %q", body)
	}
	if filepath.Base(gotPath) != "subs.txt" {
		t.Fatalf("路径不对: %q", gotPath)
	}

	if _, _, err := ReadLocalSource("file:///"+filepath.ToSlash(filepath.Join(dir, "missing.txt")), 1<<20); err == nil {
		t.Fatal("不存在的文件应该报错")
	}
}
