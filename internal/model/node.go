// Package model 定义订阅节点的统一数据模型。
package model

import (
	"fmt"
	"strconv"
	"strings"
)

// 支持的节点协议。
const (
	TypeSS        = "ss"
	TypeSSR       = "ssr"
	TypeVMess     = "vmess"
	TypeVLESS     = "vless"
	TypeTrojan    = "trojan"
	TypeHysteria2 = "hysteria2"
	TypeTUIC      = "tuic"
	TypeSocks5    = "socks5"
	TypeHTTP      = "http"
)

// SupportedTypes 是解析器能够识别的全部协议。
var SupportedTypes = map[string]bool{
	TypeSS: true, TypeSSR: true, TypeVMess: true, TypeVLESS: true,
	TypeTrojan: true, TypeHysteria2: true, TypeTUIC: true,
	TypeSocks5: true, TypeHTTP: true,
}

// Node 是一条订阅节点的统一表示。
//
// Raw 保存原始 URI（若节点来自 URI）。输出 mixed / v2ray 等透传格式时优先使用 Raw，
// 以做到零损转换；来自 Clash YAML / sing-box JSON 的节点 Raw 为空，由 ToURI 重建。
type Node struct {
	Name   string `json:"name"`
	Type   string `json:"type"`
	Server string `json:"server"`
	Port   int    `json:"port"`
	Raw    string `json:"-"`

	// 认证
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
	UUID     string `json:"uuid,omitempty"`

	// ss / ssr
	Cipher     string `json:"cipher,omitempty"`
	Plugin     string `json:"plugin,omitempty"`
	PluginOpts string `json:"plugin_opts,omitempty"`

	// ssr
	Protocol      string `json:"protocol,omitempty"`
	ProtocolParam string `json:"protocol_param,omitempty"`
	Obfs          string `json:"obfs,omitempty"`
	ObfsParam     string `json:"obfs_param,omitempty"`

	// vmess
	AlterID  int    `json:"alter_id,omitempty"`
	Security string `json:"security,omitempty"`

	// 传输层
	Network  string `json:"network,omitempty"` // tcp|ws|grpc|h2|http
	Path     string `json:"path,omitempty"`
	Host     string `json:"host,omitempty"`
	HeaderTy string `json:"header_type,omitempty"` // tcp 伪装：none|http

	// TLS
	TLS         bool     `json:"tls,omitempty"`
	SNI         string   `json:"sni,omitempty"`
	ALPN        []string `json:"alpn,omitempty"`
	Insecure    bool     `json:"insecure,omitempty"`
	Fingerprint string   `json:"fingerprint,omitempty"`

	// vless REALITY
	Reality   bool   `json:"reality,omitempty"`
	PublicKey string `json:"public_key,omitempty"`
	ShortID   string `json:"short_id,omitempty"`
	Flow      string `json:"flow,omitempty"`

	// hysteria2
	UpMbps       int    `json:"up_mbps,omitempty"`
	DownMbps     int    `json:"down_mbps,omitempty"`
	ObfsPassword string `json:"obfs_password,omitempty"`

	// tuic
	CongestionControl string `json:"congestion_control,omitempty"`
	UDPRelayMode      string `json:"udp_relay_mode,omitempty"`

	// 溯源（来源 host，不含完整 URL 与 token）
	Source string `json:"-"`
}

// Valid 判定节点是否可以进入后续渲染。
func (n *Node) Valid() bool {
	if !SupportedTypes[n.Type] {
		return false
	}
	if strings.TrimSpace(n.Server) == "" || strings.ContainsAny(n.Server, " \t\r\n") {
		return false
	}
	if n.Port < 1 || n.Port > 65535 {
		return false
	}
	switch n.Type {
	case TypeSS:
		return n.Cipher != "" && n.Password != ""
	case TypeSSR:
		return n.Cipher != "" && n.Password != ""
	case TypeVMess, TypeVLESS:
		return n.UUID != ""
	case TypeTrojan, TypeHysteria2:
		return n.Password != ""
	case TypeTUIC:
		return n.UUID != "" && n.Password != ""
	default: // socks5 / http 允许无认证
		return true
	}
}

// Key 是去重键：同协议、同地址、同凭据、同传输视为同一节点。
func (n *Node) Key() string {
	cred := ""
	switch n.Type {
	case TypeVMess, TypeVLESS:
		cred = n.UUID
	case TypeSS, TypeSSR:
		cred = n.Cipher + ":" + n.Password
	case TypeSocks5, TypeHTTP:
		cred = n.Username + ":" + n.Password
	default:
		cred = n.Password
	}
	return strings.Join([]string{
		n.Type, strings.ToLower(n.Server), strconv.Itoa(n.Port),
		cred, n.Network, n.Path, strings.ToLower(n.SNI),
	}, "|")
}

// Addr 返回 host:port。
func (n *Node) Addr() string {
	host := n.Server
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		host = "[" + host + "]"
	}
	return host + ":" + strconv.Itoa(n.Port)
}

// EnsureTLSDefaults 在 TLS 开启但未指定 SNI 时回填服务器名。
func (n *Node) EnsureTLSDefaults() {
	if (n.TLS || n.Reality) && n.SNI == "" {
		n.SNI = n.Server
	}
}

// Clone 返回深拷贝（ALPN 单独复制）。
func (n Node) Clone() Node {
	c := n
	if n.ALPN != nil {
		c.ALPN = append([]string(nil), n.ALPN...)
	}
	return c
}

// String 便于日志。
func (n *Node) String() string {
	return fmt.Sprintf("%s[%s](%s)", n.Name, n.Type, n.Addr())
}
