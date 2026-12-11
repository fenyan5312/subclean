package parse

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"subclean/internal/model"
)

func getStr(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case string:
				return t
			case int:
				return strconv.Itoa(t)
			case float64:
				if t == float64(int64(t)) {
					return strconv.FormatInt(int64(t), 10)
				}
				return strconv.FormatFloat(t, 'f', -1, 64)
			case bool:
				return strconv.FormatBool(t)
			}
		}
	}
	return ""
}

func getInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case int:
				return t
			case float64:
				return int(t)
			case string:
				if n, err := strconv.Atoi(strings.TrimSpace(t)); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func getBool(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case bool:
				return t
			case string:
				return truthy(t)
			case int:
				return t != 0
			}
		}
	}
	return false
}

func getMap(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if mm, ok := v.(map[string]any); ok {
				return mm
			}
		}
	}
	return nil
}

func getStrSlice(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case []any:
				out := make([]string, 0, len(t))
				for _, item := range t {
					if s, ok := item.(string); ok && s != "" {
						out = append(out, s)
					}
				}
				return out
			case string:
				return splitComma(t)
			}
		}
	}
	return nil
}

// parseClashYAML 解析 Clash / Mihomo 订阅中的 proxies。
func parseClashYAML(body []byte) ([]model.Node, error) {
	var doc struct {
		Proxies []map[string]any `yaml:"proxies"`
	}
	if err := yaml.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if len(doc.Proxies) == 0 {
		return nil, errors.New("proxies 为空")
	}
	nodes := make([]model.Node, 0, len(doc.Proxies))
	for i, p := range doc.Proxies {
		n, err := clashProxyToNode(p)
		if err != nil {
			continue
		}
		if n.Name == "" {
			n.Name = n.Server + ":" + strconv.Itoa(n.Port)
		}
		_ = i
		nodes = append(nodes, *n)
	}
	if len(nodes) == 0 {
		return nil, errors.New("没有可识别的代理项")
	}
	return nodes, nil
}

func clashProxyToNode(p map[string]any) (*model.Node, error) {
	typ := strings.ToLower(getStr(p, "type"))
	server := getStr(p, "server")
	port := getInt(p, "port")
	if server == "" || port == 0 {
		return nil, errors.New("缺少 server/port")
	}
	n := &model.Node{
		Name:   getStr(p, "name"),
		Server: server,
		Port:   port,
		TLS:    getBool(p, "tls"),
		SNI:    getStr(p, "sni", "servername", "peer"),
		Insecure: getBool(p, "skip-cert-verify"),
		Network:  getStr(p, "network"),
		Flow:     getStr(p, "flow"),
		AlterID:  getInt(p, "alterId", "alter-id"),
		Security: getStr(p, "cipher", "security"),
		Username: getStr(p, "username"),
		Password: getStr(p, "password"),
		UUID:     getStr(p, "uuid"),
		ALPN:     getStrSlice(p, "alpn"),
		Fingerprint: getStr(p, "client-fingerprint"),
	}
	switch typ {
	case "ss":
		n.Type = model.TypeSS
		n.Cipher = getStr(p, "cipher")
	case "ssr":
		n.Type = model.TypeSSR
		n.Cipher = getStr(p, "cipher")
		n.Protocol = getStr(p, "protocol")
		n.ProtocolParam = getStr(p, "protocol-param")
		n.Obfs = getStr(p, "obfs")
		n.ObfsParam = getStr(p, "obfs-param")
	case "vmess":
		n.Type = model.TypeVMess
	case "vless":
		n.Type = model.TypeVLESS
	case "trojan":
		n.Type = model.TypeTrojan
		n.TLS = true
	case "hysteria2", "hy2":
		n.Type = model.TypeHysteria2
		n.TLS = true
		n.Obfs = getStr(p, "obfs")
		n.ObfsPassword = getStr(p, "obfs-password")
		n.UpMbps = getInt(p, "up", "up-mbps")
		n.DownMbps = getInt(p, "down", "down-mbps")
	case "tuic":
		n.Type = model.TypeTUIC
		n.TLS = true
		n.CongestionControl = getStr(p, "congestion-controller", "congestion_control")
		n.UDPRelayMode = getStr(p, "udp-relay-mode")
	case "socks5":
		n.Type = model.TypeSocks5
	case "http":
		n.Type = model.TypeHTTP
	default:
		return nil, fmt.Errorf("不支持的 Clash 代理类型 %q", typ)
	}

	if ws := getMap(p, "ws-opts", "ws_opts"); ws != nil {
		n.Path = getStr(ws, "path")
		if h := getMap(ws, "headers"); h != nil {
			n.Host = getStr(h, "Host", "host")
		}
	}
	if gr := getMap(p, "grpc-opts", "grpc_opts"); gr != nil {
		n.Path = getStr(gr, "grpc-service-name")
	}
	if ro := getMap(p, "reality-opts", "reality_opts"); ro != nil {
		n.Reality = true
		n.PublicKey = getStr(ro, "public-key")
		n.ShortID = getStr(ro, "short-id")
	}
	if po := getMap(p, "plugin-opts", "plugin_opts"); po != nil {
		n.Plugin = getStr(p, "plugin")
		parts := make([]string, 0, 4)
		if m := getStr(po, "mode"); m != "" {
			parts = append(parts, "mode="+m)
		}
		if h := getStr(po, "host"); h != "" {
			parts = append(parts, "host="+h)
		}
		if pth := getStr(po, "path"); pth != "" {
			parts = append(parts, "path="+pth)
		}
		if getBool(po, "tls") {
			parts = append(parts, "tls")
		}
		n.PluginOpts = strings.Join(parts, ";")
	}
	if n.Network == "" {
		n.Network = "tcp"
	}
	if n.Type == model.TypeVMess && n.Security == "" {
		n.Security = "auto"
	}
	if (n.TLS || n.Reality) && n.SNI == "" {
		if n.Host != "" {
			n.SNI = n.Host
		} else {
			n.SNI = n.Server
		}
	}
	return n, nil
}
