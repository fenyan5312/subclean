package model

import (
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"
)

func b64url(s string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(s))
}

func qesc(s string) string { return url.QueryEscape(s) }

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// ToURI 把节点重新序列化为分享链接，用于 mixed / v2ray / ss 等纯节点输出。
func (n *Node) ToURI() string {
	switch n.Type {
	case TypeSS:
		return n.ssURI()
	case TypeSSR:
		return n.ssrURI()
	case TypeVMess:
		return n.vmessURI()
	case TypeVLESS:
		return n.vlessURI()
	case TypeTrojan:
		return n.trojanURI()
	case TypeHysteria2:
		return n.hysteria2URI()
	case TypeTUIC:
		return n.tuicURI()
	case TypeSocks5:
		return n.socksURI()
	case TypeHTTP:
		return n.httpURI()
	}
	return ""
}

func (n *Node) fragment() string {
	if n.Name == "" {
		return ""
	}
	return "#" + url.PathEscape(n.Name)
}

func (n *Node) ssURI() string {
	userinfo := b64url(n.Cipher + ":" + n.Password)
	q := url.Values{}
	if n.Plugin != "" {
		plugin := n.Plugin
		if n.PluginOpts != "" {
			plugin += ";" + n.PluginOpts
		}
		q.Set("plugin", plugin)
	}
	u := "ss://" + userinfo + "@" + n.Addr()
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	return u + n.fragment()
}

func (n *Node) ssrURI() string {
	proto := n.Protocol
	if proto == "" {
		proto = "origin"
	}
	obfs := n.Obfs
	if obfs == "" {
		obfs = "plain"
	}
	main := strings.Join([]string{
		n.Server, strconv.Itoa(n.Port), proto, n.Cipher, obfs,
		base64.RawURLEncoding.EncodeToString([]byte(n.Password)),
	}, ":")
	q := url.Values{}
	if n.ObfsParam != "" {
		q.Set("obfsparam", base64.RawURLEncoding.EncodeToString([]byte(n.ObfsParam)))
	}
	if n.ProtocolParam != "" {
		q.Set("protoparam", base64.RawURLEncoding.EncodeToString([]byte(n.ProtocolParam)))
	}
	if n.Name != "" {
		q.Set("remarks", base64.RawURLEncoding.EncodeToString([]byte(n.Name)))
	}
	body := main + "/?" + q.Encode()
	return "ssr://" + base64.RawURLEncoding.EncodeToString([]byte(body))
}

func (n *Node) vmessURI() string {
	obj := map[string]any{
		"v":    "2",
		"ps":   n.Name,
		"add":  n.Server,
		"port": strconv.Itoa(n.Port),
		"id":   n.UUID,
		"aid":  strconv.Itoa(n.AlterID),
		"scy":  defaultStr(n.Security, "auto"),
		"net":  defaultStr(n.Network, "tcp"),
		"type": defaultStr(n.HeaderTy, "none"),
		"host": n.Host,
		"path": n.Path,
		"tls":  ternary(n.TLS, "tls", ""),
		"sni":  n.SNI,
		"fp":   n.Fingerprint,
	}
	if len(n.ALPN) > 0 {
		obj["alpn"] = strings.Join(n.ALPN, ",")
	}
	b, _ := json.Marshal(obj)
	return "vmess://" + base64.StdEncoding.EncodeToString(b)
}

func (n *Node) vlessURI() string {
	q := url.Values{}
	q.Set("encryption", "none")
	security := "none"
	if n.Reality {
		security = "reality"
	} else if n.TLS {
		security = "tls"
	}
	q.Set("security", security)
	if n.SNI != "" {
		q.Set("sni", n.SNI)
	}
	if n.Fingerprint != "" {
		q.Set("fp", n.Fingerprint)
	}
	if n.Reality {
		q.Set("pbk", n.PublicKey)
		if n.ShortID != "" {
			q.Set("sid", n.ShortID)
		}
	}
	if n.Flow != "" {
		q.Set("flow", n.Flow)
	}
	if n.Network != "" {
		q.Set("type", n.Network)
	}
	if n.Path != "" {
		q.Set("path", n.Path)
	}
	if n.Host != "" {
		q.Set("host", n.Host)
	}
	if n.Network == "grpc" && n.Path != "" {
		q.Set("serviceName", strings.TrimPrefix(n.Path, "/"))
	}
	if len(n.ALPN) > 0 {
		q.Set("alpn", strings.Join(n.ALPN, ","))
	}
	if n.Insecure {
		q.Set("allowInsecure", "1")
	}
	return "vless://" + url.PathEscape(n.UUID) + "@" + n.Addr() + "?" + q.Encode() + n.fragment()
}

func (n *Node) trojanURI() string {
	q := url.Values{}
	if n.SNI != "" {
		q.Set("sni", n.SNI)
	}
	if n.TLS {
		q.Set("security", "tls")
	}
	if len(n.ALPN) > 0 {
		q.Set("alpn", strings.Join(n.ALPN, ","))
	}
	if n.Insecure {
		q.Set("allowInsecure", "1")
	}
	if n.Network != "" && n.Network != "tcp" {
		q.Set("type", n.Network)
	}
	if n.Path != "" {
		q.Set("path", n.Path)
	}
	if n.Host != "" {
		q.Set("host", n.Host)
	}
	if n.Fingerprint != "" {
		q.Set("fp", n.Fingerprint)
	}
	u := "trojan://" + url.PathEscape(n.Password) + "@" + n.Addr()
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	return u + n.fragment()
}

func (n *Node) hysteria2URI() string {
	q := url.Values{}
	if n.SNI != "" {
		q.Set("sni", n.SNI)
	}
	if n.Insecure {
		q.Set("insecure", "1")
	}
	if n.Obfs != "" {
		q.Set("obfs", n.Obfs)
		if n.ObfsPassword != "" {
			q.Set("obfs-password", n.ObfsPassword)
		}
	}
	if n.UpMbps > 0 {
		q.Set("up", strconv.Itoa(n.UpMbps))
	}
	if n.DownMbps > 0 {
		q.Set("down", strconv.Itoa(n.DownMbps))
	}
	if len(n.ALPN) > 0 {
		q.Set("alpn", strings.Join(n.ALPN, ","))
	}
	u := "hysteria2://" + url.PathEscape(n.Password) + "@" + n.Addr()
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	return u + n.fragment()
}

func (n *Node) tuicURI() string {
	q := url.Values{}
	if n.SNI != "" {
		q.Set("sni", n.SNI)
	}
	if len(n.ALPN) > 0 {
		q.Set("alpn", strings.Join(n.ALPN, ","))
	}
	if n.CongestionControl != "" {
		q.Set("congestion_control", n.CongestionControl)
	}
	if n.UDPRelayMode != "" {
		q.Set("udp_relay_mode", n.UDPRelayMode)
	}
	if n.Insecure {
		q.Set("allow_insecure", "1")
	}
	u := "tuic://" + url.PathEscape(n.UUID) + ":" + url.PathEscape(n.Password) + "@" + n.Addr()
	if enc := q.Encode(); enc != "" {
		u += "?" + enc
	}
	return u + n.fragment()
}

func (n *Node) socksURI() string {
	u := "socks5://"
	if n.Username != "" || n.Password != "" {
		u += url.PathEscape(n.Username) + ":" + url.PathEscape(n.Password) + "@"
	}
	return u + n.Addr() + n.fragment()
}

func (n *Node) httpURI() string {
	scheme := "http"
	if n.TLS {
		scheme = "https"
	}
	u := scheme + "://"
	if n.Username != "" || n.Password != "" {
		u += url.PathEscape(n.Username) + ":" + url.PathEscape(n.Password) + "@"
	}
	return u + n.Addr() + n.fragment()
}

func defaultStr(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

func ternary(cond bool, a, b string) string {
	if cond {
		return a
	}
	return b
}

// BoolStr 供其他包复用。
func BoolStr(b bool) string { return boolStr(b) }
