package api

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLocalImport 覆盖本地聚合导入的三条路径：
//  1. 不写协议的 127.0.0.1:port 地址
//  2. file:// 本地节点文件
//  3. file:// 本地清单（一行一条订阅）自动展开
func TestLocalImport(t *testing.T) {
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			fmt.Fprint(w, "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@10.0.0.1:8388#NODE-A\n")
		case "/b":
			fmt.Fprint(w, "trojan://tpass@10.0.0.2:443?sni=example.com#NODE-B\n")
		default:
			http.NotFound(w, r)
		}
	}))
	defer src.Close()

	_, ts := newApp(t)
	dir := t.TempDir()
	nodeFile := filepath.Join(dir, "nodes.txt")
	if err := os.WriteFile(nodeFile, []byte("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@10.0.0.9:8388#FILE-NODE\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	listFile := filepath.Join(dir, "list.txt")
	list := "# 本地清单\n" + src.URL + "/a\n" + src.URL + "/b\n"
	if err := os.WriteFile(listFile, []byte(list), 0o644); err != nil {
		t.Fatal(err)
	}

	// 1) 无协议本地地址
	schemeless := strings.TrimPrefix(src.URL, "http://") + "/a"
	resp, body := get(t, ts.URL+"/sub?target=mixed&url="+escape(schemeless))
	if resp.StatusCode != 200 || !strings.Contains(decodeMixed(t, body), "NODE-A") {
		t.Fatalf("无协议本地地址导入失败: %d %s", resp.StatusCode, body)
	}

	// 2) file:// 单文件
	resp, body = get(t, ts.URL+"/sub?target=mixed&url="+escape("file:///"+filepath.ToSlash(nodeFile)))
	if resp.StatusCode != 200 || !strings.Contains(decodeMixed(t, body), "FILE-NODE") {
		t.Fatalf("file:// 单文件导入失败: %d %s", resp.StatusCode, body)
	}

	// 3) file:// 清单展开
	resp, body = get(t, ts.URL+"/sub?target=mixed&url="+escape("file:///"+filepath.ToSlash(listFile)))
	out := decodeMixed(t, body)
	if resp.StatusCode != 200 || !strings.Contains(out, "NODE-A") || !strings.Contains(out, "NODE-B") {
		t.Fatalf("清单展开失败: %d %s", resp.StatusCode, body)
	}
}

func escape(s string) string {
	return strings.NewReplacer(":", "%3A", "/", "%2F", "?", "%3F", "&", "%26", "=", "%3D").Replace(s)
}

func decodeMixed(t *testing.T, body []byte) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(body)))
	if err != nil {
		// 也接受 RawStd 变体
		raw, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(body)))
		if err != nil {
			t.Fatalf("mixed 输出不是 base64: %v", err)
		}
	}
	return string(raw)
}
