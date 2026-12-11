package emit

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"subclean/internal/model"
)

func TestRenderSingboxValid(t *testing.T) {
	plan := miniPlan(t)
	nodes := append(demoNodes(),
		model.Node{
			Name: "🇺🇸 VLESS-Reality", Type: model.TypeVLESS, Server: "203.0.113.5", Port: 443,
			UUID: "11111111-2222-3333-4444-555555555555", TLS: true, Reality: true,
			SNI: "www.microsoft.com", PublicKey: "PUBKEY", ShortID: "ab12",
			Network: "grpc", Path: "gsvc", Flow: "xtls-rprx-vision",
		},
		model.Node{
			Name: "🇭🇰 Hysteria2", Type: model.TypeHysteria2, Server: "203.0.113.6", Port: 8443,
			Password: "pw", SNI: "hy.example.com", Obfs: "salamander", ObfsPassword: "op",
			UpMbps: 50, DownMbps: 200,
		},
	)
	out, err := renderSingbox(nodes, plan, Options{Groups: true})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(out, &cfg); err != nil {
		t.Fatalf("JSON 非法: %v", err)
	}
	outs, ok := cfg["outbounds"].([]any)
	if !ok || len(outs) < 6 {
		t.Fatalf("outbounds 数量不足: %v", cfg["outbounds"])
	}
	tags := map[string]bool{}
	var hasSelector, hasUrltest, hasReality bool
	for _, raw := range outs {
		o := raw.(map[string]any)
		tag, _ := o["tag"].(string)
		if tag != "" {
			if tags[tag] {
				t.Fatalf("tag 重复: %s", tag)
			}
			tags[tag] = true
		}
		switch o["type"] {
		case "selector":
			hasSelector = true
			if _, ok := o["default"].(string); !ok {
				t.Errorf("selector 缺少 default: %v", o)
			}
		case "urltest":
			hasUrltest = true
		case "vless":
			if tls, ok := o["tls"].(map[string]any); ok {
				if re, ok := tls["reality"].(map[string]any); ok && re["public_key"] == "PUBKEY" {
					hasReality = true
				}
			}
		}
	}
	if !hasSelector || !hasUrltest {
		t.Fatalf("缺少 selector/urltest 出站")
	}
	if !hasReality {
		t.Fatalf("REALITY 信息丢失")
	}
	route, _ := cfg["route"].(map[string]any)
	if _, ok := route["final"].(string); !ok {
		t.Fatalf("route.final 缺失: %v", route)
	}
	if rules, ok := route["rules"].([]any); !ok || len(rules) == 0 {
		t.Fatalf("route.rules 为空")
	}
}

func TestRenderPlainBase64(t *testing.T) {
	nodes := demoNodes()
	out, err := renderPlain(nodes, plainAll, Options{})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.StdEncoding.DecodeString(string(out))
	if err != nil {
		t.Fatalf("输出不是合法 base64: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	if len(lines) != len(nodes) {
		t.Fatalf("节点行数不符: %d", len(lines))
	}
	if !strings.HasPrefix(lines[0], "ss://") {
		t.Fatalf("首行不是 ss 链接: %s", lines[0])
	}
}

func TestRenderPlainListAndFilter(t *testing.T) {
	nodes := append(demoNodes(), model.Node{
		Name: "VM", Type: model.TypeVMess, Server: "1.2.3.4", Port: 443,
		UUID: "uuid", Security: "auto", Network: "tcp",
	})
	out, err := renderPlain(nodes, plainV2Ray, Options{List: true})
	if err != nil {
		t.Fatal(err)
	}
	if strings.HasPrefix(string(out), "ss://") || strings.Contains(string(out), "\nss://") {
		t.Fatalf("v2ray 过滤失败: %s", out)
	}
	if !strings.HasPrefix(string(out), "vmess://") {
		t.Fatalf("应输出 vmess 链接: %s", out)
	}
}

func TestRenderNoNodes(t *testing.T) {
	if _, err := renderPlain(nil, plainAll, Options{}); err != ErrNoNode {
		t.Fatalf("空节点应返回 ErrNoNode，实际 %v", err)
	}
}

func TestFilterUnsupported(t *testing.T) {
	nodes := []model.Node{
		{Name: "vless", Type: model.TypeVLESS, Server: "1.1.1.1", Port: 443, UUID: "u"},
		{Name: "ss", Type: model.TypeSS, Server: "2.2.2.2", Port: 443, Cipher: "aes-128-gcm", Password: "p"},
	}
	out, dropped := FilterFor("surge", nodes)
	if len(out) != 1 || dropped != 1 || out[0].Type != model.TypeSS {
		t.Fatalf("surge 应剔除 vless: %+v dropped=%d", out, dropped)
	}
	out2, dropped2 := FilterFor("clash", nodes)
	if len(out2) != 2 || dropped2 != 0 {
		t.Fatalf("clash 应保留全部: %+v", out2)
	}
}

func TestSurgeHeader(t *testing.T) {
	plan := miniPlan(t)
	out, err := renderSurge(demoNodes(), plan, Options{Groups: true, ManagedURL: "https://x.test/sub?target=surge"})
	if err != nil {
		t.Fatal(err)
	}
	s := string(out)
	if !strings.HasPrefix(s, "#!MANAGED-CONFIG https://x.test/sub?target=surge") {
		t.Fatalf("缺少 MANAGED-CONFIG 头:\n%s", head(s, 200))
	}
	for _, want := range []string{"[Proxy]", "[Proxy Group]", "[Rule]", "FINAL,"} {
		if !strings.Contains(s, want) {
			t.Fatalf("Surge 输出缺少 %s", want)
		}
	}
}
