package parse

import (
	"encoding/base64"
	"strings"
	"testing"

	"subclean/internal/model"
)

const demoSS = "ss://YWVzLTI1Ni1nY206ZGVtby1wYXNzd29yZA@192.0.2.10:8388#Demo-HongKong"

func TestParseBase64Subscription(t *testing.T) {
	plain := demoSS + "\nss://YWVzLTI1Ni1nY206ZGVtby1wYXNzd29yZA@198.51.100.20:8388#Demo-Tokyo"
	body := base64.StdEncoding.EncodeToString([]byte(plain))
	res := ParseContent([]byte(body), "sub.example.com")
	if len(res.Nodes) != 2 {
		t.Fatalf("应解析 2 个节点，实际 %d（warnings: %v）", len(res.Nodes), res.Warnings)
	}
	if res.Format != "base64" {
		t.Errorf("format = %q，期望 base64", res.Format)
	}
	if res.Nodes[0].Name != "Demo-HongKong" {
		t.Errorf("名称错误: %q", res.Nodes[0].Name)
	}
	if res.Nodes[0].Source != "sub.example.com" {
		t.Errorf("来源标记丢失")
	}
}

func TestParseURLSafeBase64NoPadding(t *testing.T) {
	plain := demoSS + "\n" + demoSS + "x"
	body := strings.TrimRight(base64.URLEncoding.EncodeToString([]byte(plain)), "=")
	res := ParseContent([]byte(body), "")
	if len(res.Nodes) == 0 {
		t.Fatalf("url-safe base64 未解析: %v", res.Warnings)
	}
}

func TestParsePlainSubscription(t *testing.T) {
	body := "# 注释\n" + demoSS + "\r\n\r\n" + demoSS + "2\n"
	res := ParseContent([]byte(body), "")
	if len(res.Nodes) != 2 {
		t.Fatalf("应得到 2 个节点，实际 %d", len(res.Nodes))
	}
	if res.Format != "uri" {
		t.Errorf("format = %q", res.Format)
	}
}

func TestParseClashYAML(t *testing.T) {
	body := `
proxies:
  - name: "HK 01"
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-256-gcm
    password: demo-password
    udp: true
  - name: "JP ws"
    type: vmess
    server: 198.51.100.20
    port: 443
    uuid: 7b9c5f7c-0000-4000-8000-000000000000
    alterId: 0
    cipher: auto
    tls: true
    servername: jp.example.com
    network: ws
    ws-opts:
      path: /ws
      headers:
        Host: jp.example.com
`
	res := ParseContent([]byte(body), "")
	if len(res.Nodes) != 2 {
		t.Fatalf("应解析 2 个节点，实际 %d（%v）", len(res.Nodes), res.Warnings)
	}
	if res.Format != "clash" {
		t.Errorf("format = %q", res.Format)
	}
	if res.Nodes[1].Path != "/ws" || res.Nodes[1].Host != "jp.example.com" {
		t.Errorf("ws-opts 解析错误: %+v", res.Nodes[1])
	}
	if res.Nodes[1].SNI != "jp.example.com" {
		t.Errorf("SNI 错误: %q", res.Nodes[1].SNI)
	}
}

func TestParseSingboxJSON(t *testing.T) {
	body := `{
      "outbounds": [
        {"type":"selector","tag":"proxy","outbounds":["a"]},
        {"type":"shadowsocks","tag":"a","server":"192.0.2.10","server_port":8388,
         "method":"aes-256-gcm","password":"demo-password"},
        {"type":"vless","tag":"b","server":"198.51.100.20","server_port":443,
         "uuid":"11111111-2222-3333-4444-555555555555",
         "tls":{"enabled":true,"server_name":"x.example.com"},
         "transport":{"type":"ws","path":"/ws"}}
      ]
    }`
	res := ParseContent([]byte(body), "")
	if len(res.Nodes) != 2 {
		t.Fatalf("应解析 2 个节点，实际 %d（%v）", len(res.Nodes), res.Warnings)
	}
	if res.Format != "singbox" {
		t.Errorf("format = %q", res.Format)
	}
	if res.Nodes[0].Type != model.TypeSS || res.Nodes[0].Cipher != "aes-256-gcm" {
		t.Errorf("ss 字段错误: %+v", res.Nodes[0])
	}
}

func TestParseHTMLPageGivesWarning(t *testing.T) {
	res := ParseContent([]byte("<!doctype html><html><body>404</body></html>"), "x.com")
	if len(res.Nodes) != 0 {
		t.Fatal("HTML 不应解析出节点")
	}
	if len(res.Warnings) == 0 {
		t.Fatal("应给出警告")
	}
}

func TestParseMixedLines(t *testing.T) {
	body := demoSS + " " + strings.Replace(demoSS, "Demo-HongKong", "Demo-2", 1)
	res := ParseContent([]byte(body), "")
	if len(res.Nodes) != 2 {
		t.Fatalf("同一行多个链接应拆开，实际 %d", len(res.Nodes))
	}
}

func TestEmptyContent(t *testing.T) {
	if res := ParseContent(nil, ""); len(res.Nodes) != 0 || len(res.Warnings) == 0 {
		t.Fatal("空内容应返回警告且无节点")
	}
}

func TestLooseDecode(t *testing.T) {
	if out, ok := LooseDecode("aGVsbG8="); !ok || out != "hello" {
		t.Fatalf("std base64 解码失败: %q %v", out, ok)
	}
	if out, ok := LooseDecode("aGVsbG8"); !ok || out != "hello" {
		t.Fatalf("无 padding 解码失败: %q %v", out, ok)
	}
	if out, ok := LooseDecode(" aG Vs bG8=\n"); !ok || out != "hello" {
		t.Fatalf("含空白解码失败: %q %v", out, ok)
	}
	if _, ok := LooseDecode("这不是 base64!!!"); ok {
		t.Fatal("非法输入不应解码成功")
	}
}
