package parse

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	"subclean/internal/model"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
func b64u(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

func TestParseSS(t *testing.T) {
	userinfo := b64u("aes-256-gcm:demo-password")
	cases := []struct {
		name string
		uri  string
	}{
		{"sip002", "ss://" + userinfo + "@192.0.2.10:8388#Demo-HongKong"},
		{"legacy", "ss://" + b64("aes-256-gcm:demo-password@192.0.2.10:8388") + "#Demo-HongKong"},
		{"plain", "ss://aes-256-gcm:demo-password@192.0.2.10:8388#Demo-HongKong"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			n, err := ParseURI(c.uri)
			if err != nil {
				t.Fatalf("解析失败: %v", err)
			}
			if n.Type != model.TypeSS || n.Cipher != "aes-256-gcm" || n.Password != "demo-password" {
				t.Fatalf("字段错误: %+v", n)
			}
			if n.Server != "192.0.2.10" || n.Port != 8388 {
				t.Fatalf("地址错误: %s:%d", n.Server, n.Port)
			}
			if n.Name != "Demo-HongKong" {
				t.Fatalf("名称错误: %q", n.Name)
			}
			if !n.Valid() {
				t.Fatal("节点应有效")
			}
		})
	}
}

func TestParseSSPlugin(t *testing.T) {
	uri := "ss://" + b64u("aes-256-gcm:pw") + "@1.2.3.4:443?plugin=" +
		"obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dbing.com#OBFS"
	n, err := ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if n.Plugin != "obfs-local" {
		t.Fatalf("plugin = %q", n.Plugin)
	}
	if !strings.Contains(n.PluginOpts, "obfs=http") {
		t.Fatalf("plugin opts = %q", n.PluginOpts)
	}
}

func TestParseSSR(t *testing.T) {
	body := "1.2.3.4:8388:origin:aes-256-cfb:plain:" + b64u("ssrpass") +
		"/?remarks=" + b64u("SSR 节点") + "&obfsparam=" + b64u("obfs.example.com")
	n, err := ParseURI("ssr://" + b64u(body))
	if err != nil {
		t.Fatal(err)
	}
	if n.Type != model.TypeSSR || n.Password != "ssrpass" || n.Name != "SSR 节点" {
		t.Fatalf("解析错误: %+v", n)
	}
	if n.ObfsParam != "obfs.example.com" {
		t.Fatalf("obfsparam 错误: %q", n.ObfsParam)
	}
}

func TestParseVMess(t *testing.T) {
	obj := map[string]any{
		"v": "2", "ps": "VM 节点", "add": "1.2.3.4", "port": "443",
		"id": "7b9c5f7c-0000-4000-8000-000000000000", "aid": "0",
		"scy": "auto", "net": "ws", "type": "none",
		"host": "h.example.com", "path": "/ws", "tls": "tls", "sni": "h.example.com",
	}
	raw, _ := json.Marshal(obj)
	n, err := ParseURI("vmess://" + b64(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if n.Type != model.TypeVMess || n.UUID == "" || n.Port != 443 {
		t.Fatalf("解析错误: %+v", n)
	}
	if n.Network != "ws" || n.Path != "/ws" || !n.TLS {
		t.Fatalf("传输/TLS 错误: %+v", n)
	}
}

func TestParseVMessNumericFields(t *testing.T) {
	obj := `{"v":"2","ps":"n","add":"1.2.3.4","port":8080,"id":"uuid","aid":0,"net":"tcp"}`
	n, err := ParseURI("vmess://" + b64(obj))
	if err != nil {
		t.Fatal(err)
	}
	if n.Port != 8080 || n.AlterID != 0 {
		t.Fatalf("数字字段解析错误: %+v", n)
	}
}

func TestParseVLESSReality(t *testing.T) {
	uri := "vless://11111111-2222-3333-4444-555555555555@1.2.3.4:443" +
		"?encryption=none&security=reality&sni=www.microsoft.com&fp=chrome&pbk=PUBKEY&sid=ab12" +
		"&flow=xtls-rprx-vision&type=grpc&serviceName=grpcsvc#VLESS-Reality"
	n, err := ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if !n.Reality || !n.TLS || n.PublicKey != "PUBKEY" || n.ShortID != "ab12" {
		t.Fatalf("reality 字段错误: %+v", n)
	}
	if n.Flow != "xtls-rprx-vision" || n.Network != "grpc" || n.Path != "grpcsvc" {
		t.Fatalf("flow/transport 错误: %+v", n)
	}
}

func TestParseTrojan(t *testing.T) {
	uri := "trojan://passwd@1.2.3.4:443?sni=t.example.com&allowInsecure=1&type=ws&path=/ws&host=h.com#TJ"
	n, err := ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if n.Type != model.TypeTrojan || n.Password != "passwd" || !n.TLS {
		t.Fatalf("解析错误: %+v", n)
	}
	if !n.Insecure || n.Network != "ws" || n.Path != "/ws" {
		t.Fatalf("传输字段错误: %+v", n)
	}
}

func TestParseHysteria2(t *testing.T) {
	uri := "hysteria2://authpass@1.2.3.4:8443?sni=hy.example.com&insecure=1&obfs=salamander&obfs-password=op&up=50&down=200#HY2"
	n, err := ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if n.Type != model.TypeHysteria2 || n.Password != "authpass" {
		t.Fatalf("解析错误: %+v", n)
	}
	if n.Obfs != "salamander" || n.ObfsPassword != "op" || n.UpMbps != 50 || n.DownMbps != 200 {
		t.Fatalf("hysteria2 字段错误: %+v", n)
	}
	if alt, err := ParseURI(strings.Replace(uri, "hysteria2://", "hy2://", 1)); err != nil || alt.Type != model.TypeHysteria2 {
		t.Fatalf("hy2 别名解析失败: %v", err)
	}
}

func TestParseTUIC(t *testing.T) {
	uri := "tuic://uuid-1:pw-1@1.2.3.4:443?sni=t.example.com&alpn=h3,h2&congestion_control=bbr&udp_relay_mode=native#TUIC"
	n, err := ParseURI(uri)
	if err != nil {
		t.Fatal(err)
	}
	if n.UUID != "uuid-1" || n.Password != "pw-1" {
		t.Fatalf("凭据错误: %+v", n)
	}
	if len(n.ALPN) != 2 || n.CongestionControl != "bbr" {
		t.Fatalf("tuic 字段错误: %+v", n)
	}
}

func TestParseSocksAndHTTP(t *testing.T) {
	s5, err := ParseURI("socks5://user:pass@1.2.3.4:1080#S5")
	if err != nil || s5.Username != "user" || s5.Password != "pass" {
		t.Fatalf("socks5 解析失败: %v %+v", err, s5)
	}
	h, err := ParseURI("http://user:pass@1.2.3.4:8080#HP")
	if err != nil || h.Type != model.TypeHTTP || h.Username != "user" {
		t.Fatalf("http 解析失败: %v %+v", err, h)
	}
	if h, _ := ParseURI("https://1.2.3.4:8443"); h == nil || !h.TLS {
		t.Fatal("https 应带 TLS")
	}
}

func TestInvalidURIs(t *testing.T) {
	cases := []string{
		"", "ss://", "ss://not-base64", "vmess://@@@", "vless://@1.2.3.4:443",
		"trojan://pass@1.2.3.4", "hysteria2://@:443", "ftp://1.2.3.4:21",
		"ss://YWVzLTI1Ni1nY206cGFzcw@host:notaport",
	}
	for _, c := range cases {
		if n, err := ParseURI(c); err == nil && (n == nil || n.Valid()) {
			t.Errorf("应当报错或产生无效节点: %q -> %+v", c, n)
		}
	}
}

func TestToURIRoundTrip(t *testing.T) {
	uris := []string{
		"ss://" + b64u("aes-256-gcm:pw") + "@1.2.3.4:8388#SS",
		"trojan://pw@1.2.3.4:443?sni=x.com#TJ",
		"hysteria2://pw@1.2.3.4:443?sni=x.com#HY",
		"vless://uuid@1.2.3.4:443?encryption=none&security=tls&sni=x.com&type=ws&path=%2Fws#VL",
		"socks5://u:p@1.2.3.4:1080#S5",
	}
	for _, uri := range uris {
		n, err := ParseURI(uri)
		if err != nil {
			t.Fatalf("原始解析失败 %s: %v", uri, err)
		}
		rebuilt, err := ParseURI(n.ToURI())
		if err != nil {
			t.Fatalf("重建后无法解析 %s -> %s: %v", uri, n.ToURI(), err)
		}
		if rebuilt.Type != n.Type || rebuilt.Server != n.Server || rebuilt.Port != n.Port {
			t.Errorf("重建丢字段 %s -> %+v", uri, rebuilt)
		}
		if rebuilt.Password != n.Password || rebuilt.UUID != n.UUID {
			t.Errorf("重建丢凭据 %s -> %+v", uri, rebuilt)
		}
	}
}
