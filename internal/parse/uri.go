package parse

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	"subclean/internal/model"
)

// ErrUnknownScheme 表示分享链接的协议头不在支持范围内。
var ErrUnknownScheme = errors.New("unsupported scheme")

// SchemeOf 返回去掉 :// 的小写协议名。
func SchemeOf(raw string) string {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return ""
	}
	return strings.ToLower(raw[:i])
}

// IsNodeURI 判断一行文本是否是可解析的节点分享链接。
func IsNodeURI(line string) bool {
	s := SchemeOf(strings.TrimSpace(line))
	switch s {
	case "ss", "ssr", "vmess", "vless", "trojan", "hysteria2", "hy2", "tuic", "socks5", "socks", "http", "https":
		return true
	}
	return false
}

// ParseURI 解析单条节点分享链接。
func ParseURI(raw string) (*model.Node, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty uri")
	}
	switch SchemeOf(raw) {
	case "ss":
		return parseSS(raw)
	case "ssr":
		return parseSSR(raw)
	case "vmess":
		return parseVMess(raw)
	case "vless":
		return parseVLESS(raw)
	case "trojan":
		return parseTrojan(raw)
	case "hysteria2", "hy2":
		return parseHysteria2(raw)
	case "tuic":
		return parseTUIC(raw)
	case "socks5", "socks":
		return parseSocks(raw)
	case "http", "https":
		return parseHTTPProxy(raw)
	}
	return nil, ErrUnknownScheme
}

func splitFragment(raw string) (body, name string) {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		name = raw[i+1:]
		body = raw[:i]
		if d, err := url.PathUnescape(name); err == nil {
			name = d
		}
	} else {
		body = raw
	}
	return body, strings.TrimSpace(name)
}

func splitQuery(raw string) (body string, q url.Values) {
	q = url.Values{}
	if i := strings.IndexByte(raw, '?'); i >= 0 {
		if v, err := url.ParseQuery(raw[i+1:]); err == nil {
			q = v
		}
		return raw[:i], q
	}
	return raw, q
}

func splitHostPort(s string) (string, int, error) {
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, fmt.Errorf("地址格式不正确: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return "", 0, fmt.Errorf("端口不合法: %q", portStr)
	}
	host = strings.Trim(host, "[]")
	if host == "" {
		return "", 0, errors.New("主机为空")
	}
	return host, port, nil
}

func decodeMaybeBase64(s string) string {
	if out, ok := LooseDecode(s); ok {
		return out
	}
	return s
}

func atoiDefault(s string, def int) int {
	if s == "" {
		return def
	}
	if v, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
		return v
	}
	return def
}

func truthy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes", "on", "tls", "reality":
		return true
	}
	return false
}

func splitComma(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ---------- ss ----------

func parseSS(raw string) (*model.Node, error) {
	body, name := splitFragment(strings.TrimPrefix(raw, "ss://"))
	body, q := splitQuery(body)

	var userinfo, hostport string
	if i := strings.LastIndexByte(body, '@'); i >= 0 {
		userinfo, hostport = body[:i], body[i+1:]
	} else {
		decoded, ok := LooseDecode(body)
		if !ok {
			return nil, errors.New("ss 链接既无 userinfo 也不是合法 base64")
		}
		if i := strings.LastIndexByte(decoded, '@'); i >= 0 {
			userinfo, hostport = decoded[:i], decoded[i+1:]
		} else {
			return nil, errors.New("ss 链接缺少 host:port")
		}
	}

	// userinfo 可能是 base64(method:password)，也可能是明文 method:password
	if !strings.Contains(userinfo, ":") {
		if d, ok := LooseDecode(userinfo); ok {
			userinfo = d
		}
	}
	i := strings.IndexByte(userinfo, ':')
	if i <= 0 {
		return nil, fmt.Errorf("ss 凭据不合法: %q", userinfo)
	}
	method := strings.TrimSpace(userinfo[:i])
	password := userinfo[i+1:]

	host, port, err := splitHostPort(hostport)
	if err != nil {
		return nil, err
	}

	n := &model.Node{
		Name: name, Type: model.TypeSS, Server: host, Port: port,
		Cipher: method, Password: password, Raw: raw,
	}
	if plugin := q.Get("plugin"); plugin != "" {
		applySSPlugin(n, plugin)
	}
	if n.Name == "" {
		n.Name = host + ":" + strconv.Itoa(port)
	}
	return n, nil
}

func applySSPlugin(n *model.Node, plugin string) {
	// 形如 obfs-local;obfs=http;obfs-host=bing.com
	parts := strings.Split(plugin, ";")
	if len(parts) == 0 {
		return
	}
	pname := strings.TrimSpace(parts[0])
	opts := map[string]string{}
	for _, p := range parts[1:] {
		if k, v, ok := strings.Cut(p, "="); ok {
			opts[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	n.Plugin = pname
	n.PluginOpts = strings.Join(parts[1:], ";")
}

// ---------- ssr ----------

func parseSSR(raw string) (*model.Node, error) {
	body := strings.TrimPrefix(raw, "ssr://")
	decoded, ok := LooseDecode(body)
	if !ok {
		return nil, errors.New("ssr 链接不是合法 base64")
	}
	decoded = strings.TrimSpace(decoded)
	main, q := splitQuery(decoded)
	main = strings.TrimSuffix(main, "/")
	parts := strings.Split(main, ":")
	if len(parts) < 6 {
		return nil, fmt.Errorf("ssr 字段不足: %d", len(parts))
	}
	tail := parts[len(parts)-5:]
	host := strings.Join(parts[:len(parts)-5], ":")
	if host == "" {
		return nil, errors.New("ssr 主机为空")
	}
	port := atoiDefault(tail[0], 0)
	protocol := tail[1]
	method := tail[2]
	obfs := tail[3]
	password := decodeMaybeBase64(tail[4])

	n := &model.Node{
		Name: "", Type: model.TypeSSR, Server: host, Port: port,
		Protocol: protocol, Cipher: method, Obfs: obfs, Password: password, Raw: raw,
	}
	if v := q.Get("obfsparam"); v != "" {
		n.ObfsParam = decodeMaybeBase64(v)
	}
	if v := q.Get("protoparam"); v != "" {
		n.ProtocolParam = decodeMaybeBase64(v)
	}
	if v := q.Get("remarks"); v != "" {
		n.Name = decodeMaybeBase64(v)
	}
	if n.Name == "" {
		n.Name = host + ":" + strconv.Itoa(port)
	}
	return n, nil
}

// ---------- vmess ----------

func parseVMess(raw string) (*model.Node, error) {
	body := strings.TrimPrefix(raw, "vmess://")
	if i := strings.IndexByte(body, '#'); i >= 0 {
		body = body[:i]
	}
	decoded, ok := LooseDecode(body)
	if !ok {
		return nil, errors.New("vmess 链接不是合法 base64")
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(decoded), &m); err != nil {
		return nil, fmt.Errorf("vmess JSON 解析失败: %w", err)
	}
	str := func(k string) string {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				return t
			case float64:
				return strconv.FormatInt(int64(t), 10)
			case bool:
				if t {
					return "1"
				}
				return "0"
			}
		}
		return ""
	}
	host := str("add")
	port := atoiDefault(str("port"), 0)
	if host == "" || port == 0 {
		return nil, errors.New("vmess 缺少 add/port")
	}
	n := &model.Node{
		Name: str("ps"), Type: model.TypeVMess, Server: host, Port: port,
		UUID: str("id"), AlterID: atoiDefault(str("aid"), 0),
		Security: defaultIfEmpty(str("scy"), "auto"),
		Network:  defaultIfEmpty(str("net"), "tcp"),
		HeaderTy: defaultIfEmpty(str("type"), "none"),
		Host:     str("host"), Path: str("path"),
		TLS:         truthy(str("tls")),
		SNI:         str("sni"),
		Fingerprint: str("fp"),
		ALPN:        splitComma(str("alpn")),
		Raw:         raw,
	}
	if n.SNI == "" && n.TLS {
		if h := str("host"); h != "" {
			n.SNI = h
		} else {
			n.SNI = host
		}
	}
	if n.Name == "" {
		n.Name = host + ":" + strconv.Itoa(port)
	}
	return n, nil
}

// ---------- vless ----------

func parseVLESS(raw string) (*model.Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("vless 链接解析失败: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("vless 缺少 uuid")
	}
	port := atoiDefault(u.Port(), 0)
	if u.Hostname() == "" || port == 0 {
		return nil, errors.New("vless 缺少 host:port")
	}
	q := u.Query()
	n := &model.Node{
		Name: u.Fragment, Type: model.TypeVLESS,
		Server: u.Hostname(), Port: port, UUID: u.User.Username(),
		Network: q.Get("type"), Path: q.Get("path"), Host: q.Get("host"),
		Security: q.Get("encryption"), Flow: q.Get("flow"),
		Fingerprint: q.Get("fp"),
		ALPN:        splitComma(q.Get("alpn")),
		Insecure:    truthy(q.Get("allowInsecure")),
		Raw:         raw,
	}
	switch strings.ToLower(q.Get("security")) {
	case "tls":
		n.TLS = true
	case "reality":
		n.TLS = true
		n.Reality = true
		n.PublicKey = q.Get("pbk")
		n.ShortID = q.Get("sid")
	}
	n.SNI = q.Get("sni")
	if n.SNI == "" {
		n.SNI = q.Get("peer")
	}
	if n.Network == "" {
		n.Network = "tcp"
	}
	if n.Network == "grpc" && n.Path == "" {
		n.Path = q.Get("serviceName")
	}
	if n.SNI == "" && (n.TLS || n.Reality) {
		n.SNI = n.Host
		if n.SNI == "" {
			n.SNI = n.Server
		}
	}
	if n.Name == "" {
		n.Name = n.Server + ":" + strconv.Itoa(port)
	}
	return n, nil
}

func parseTrojan(raw string) (*model.Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("trojan 链接解析失败: %w", err)
	}
	if u.User == nil || u.User.Username() == "" {
		return nil, errors.New("trojan 缺少密码")
	}
	port := atoiDefault(u.Port(), 0)
	if u.Hostname() == "" || port == 0 {
		return nil, errors.New("trojan 缺少 host:port")
	}
	q := u.Query()
	n := &model.Node{
		Name: u.Fragment, Type: model.TypeTrojan,
		Server: u.Hostname(), Port: port, Password: u.User.Username(),
		Network: q.Get("type"), Path: q.Get("path"), Host: q.Get("host"),
		Insecure: truthy(q.Get("allowInsecure")), TLS: true,
		ALPN:        splitComma(q.Get("alpn")),
		Fingerprint: q.Get("fp"),
		SNI:         q.Get("sni"),
		Raw:         raw,
	}
	if n.SNI == "" {
		n.SNI = q.Get("peer")
	}
	if n.Network == "" {
		n.Network = "tcp"
	}
	if n.Network == "grpc" && n.Path == "" {
		n.Path = q.Get("serviceName")
	}
	if n.SNI == "" {
		n.SNI = n.Host
		if n.SNI == "" {
			n.SNI = n.Server
		}
	}
	if n.Name == "" {
		n.Name = n.Server + ":" + strconv.Itoa(port)
	}
	return n, nil
}

func parseHysteria2(raw string) (*model.Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("hysteria2 链接解析失败: %w", err)
	}
	port := atoiDefault(u.Port(), 0)
	if u.Hostname() == "" || port == 0 {
		return nil, errors.New("hysteria2 缺少 host:port")
	}
	q := u.Query()
	password := ""
	if u.User != nil {
		password = u.User.Username()
	}
	if password == "" {
		password = q.Get("auth")
	}
	n := &model.Node{
		Name: u.Fragment, Type: model.TypeHysteria2,
		Server: u.Hostname(), Port: port, Password: password, TLS: true,
		SNI:         q.Get("sni"),
		Insecure:    truthy(q.Get("insecure")),
		Obfs:        q.Get("obfs"),
		ObfsPassword: q.Get("obfs-password"),
		UpMbps:      atoiDefault(q.Get("up"), atoiDefault(q.Get("upmbps"), 0)),
		DownMbps:    atoiDefault(q.Get("down"), atoiDefault(q.Get("downmbps"), 0)),
		ALPN:        splitComma(q.Get("alpn")),
		Raw:         raw,
	}
	if n.SNI == "" {
		n.SNI = n.Server
	}
	if n.Name == "" {
		n.Name = n.Server + ":" + strconv.Itoa(port)
	}
	return n, nil
}

func parseTUIC(raw string) (*model.Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("tuic 链接解析失败: %w", err)
	}
	port := atoiDefault(u.Port(), 0)
	if u.Hostname() == "" || port == 0 {
		return nil, errors.New("tuic 缺少 host:port")
	}
	n := &model.Node{
		Name: u.Fragment, Type: model.TypeTUIC,
		Server: u.Hostname(), Port: port, TLS: true, Raw: raw,
	}
	if u.User != nil {
		n.UUID = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			n.Password = pw
		}
	}
	q := u.Query()
	n.SNI = q.Get("sni")
	n.Insecure = truthy(q.Get("allow_insecure")) || truthy(q.Get("insecure"))
	n.CongestionControl = q.Get("congestion_control")
	n.UDPRelayMode = q.Get("udp_relay_mode")
	n.ALPN = splitComma(q.Get("alpn"))
	if n.SNI == "" {
		n.SNI = n.Server
	}
	if n.Name == "" {
		n.Name = n.Server + ":" + strconv.Itoa(port)
	}
	return n, nil
}

func parseSocks(raw string) (*model.Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("socks 链接解析失败: %w", err)
	}
	port := atoiDefault(u.Port(), 0)
	if u.Hostname() == "" || port == 0 {
		return nil, errors.New("socks 缺少 host:port")
	}
	n := &model.Node{
		Name: u.Fragment, Type: model.TypeSocks5,
		Server: u.Hostname(), Port: port, Raw: raw,
	}
	if u.User != nil {
		n.Username = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			n.Password = pw
		}
	}
	if n.Name == "" {
		n.Name = n.Server + ":" + strconv.Itoa(port)
	}
	return n, nil
}

func parseHTTPProxy(raw string) (*model.Node, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("http 代理链接解析失败: %w", err)
	}
	port := atoiDefault(u.Port(), 0)
	if u.Hostname() == "" || port == 0 {
		return nil, errors.New("http 代理缺少 host:port")
	}
	if p := strings.Trim(u.Path, "/"); p != "" {
		return nil, errors.New("这不是 http 代理链接")
	}
	n := &model.Node{
		Name: u.Fragment, Type: model.TypeHTTP,
		Server: u.Hostname(), Port: port, Raw: raw,
		TLS: strings.EqualFold(u.Scheme, "https"),
	}
	if u.User != nil {
		n.Username = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			n.Password = pw
		}
	}
	if n.Name == "" {
		n.Name = n.Server + ":" + strconv.Itoa(port)
	}
	return n, nil
}

func defaultIfEmpty(v, def string) string {
	if strings.TrimSpace(v) == "" {
		return def
	}
	return v
}

var _ = base64.StdEncoding
