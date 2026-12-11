package parse

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"

	"subclean/internal/model"
)

type sbDoc struct {
	Outbounds []map[string]any `json:"outbounds"`
}

// parseSingboxJSON 解析 sing-box 配置中的 outbounds。
func parseSingboxJSON(body []byte) ([]model.Node, error) {
	var doc sbDoc
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, err
	}
	if len(doc.Outbounds) == 0 {
		return nil, errors.New("outbounds 为空")
	}
	nodes := make([]model.Node, 0, len(doc.Outbounds))
	for _, o := range doc.Outbounds {
		if n, ok := singboxOutboundToNode(o); ok {
			nodes = append(nodes, n)
		}
	}
	if len(nodes) == 0 {
		return nil, errors.New("没有可识别的 outbound")
	}
	return nodes, nil
}

func sbInt(m map[string]any, keys ...string) int {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case int:
				return t
			case float64:
				return int(t)
			case string:
				if n, err := strconv.Atoi(t); err == nil {
					return n
				}
			}
		}
	}
	return 0
}

func sbBool(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			switch t := v.(type) {
			case bool:
				return t
			case string:
				return truthy(t)
			}
		}
	}
	return false
}

func sbMap(m map[string]any, keys ...string) map[string]any {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if mm, ok := v.(map[string]any); ok {
				return mm
			}
		}
	}
	return nil
}

func sbStrings(m map[string]any, keys ...string) []string {
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if arr, ok := v.([]any); ok {
				out := make([]string, 0, len(arr))
				for _, it := range arr {
					if s, ok := it.(string); ok {
						out = append(out, s)
					}
				}
				return out
			}
		}
	}
	return nil
}

func singboxOutboundToNode(o map[string]any) (model.Node, bool) {
	typ := strings.ToLower(getStr(o, "type"))
	server := getStr(o, "server")
	port := sbInt(o, "server_port")
	switch typ {
	case "shadowsocks", "vmess", "vless", "trojan", "hysteria2", "tuic", "socks", "http":
	default:
		return model.Node{}, false
	}
	if server == "" || port == 0 {
		return model.Node{}, false
	}
	n := model.Node{
		Name:   getStr(o, "tag"),
		Server: server,
		Port:   port,
	}
	switch typ {
	case "shadowsocks":
		n.Type = model.TypeSS
		n.Cipher = getStr(o, "method")
		n.Password = getStr(o, "password")
		n.Plugin = getStr(o, "plugin")
		n.PluginOpts = getStr(o, "plugin_opts")
	case "vmess":
		n.Type = model.TypeVMess
		n.UUID = getStr(o, "uuid")
		n.Security = getStr(o, "security")
		n.AlterID = sbInt(o, "alter_id")
	case "vless":
		n.Type = model.TypeVLESS
		n.UUID = getStr(o, "uuid")
		n.Flow = getStr(o, "flow")
	case "trojan":
		n.Type = model.TypeTrojan
		n.Password = getStr(o, "password")
		n.TLS = true
	case "hysteria2":
		n.Type = model.TypeHysteria2
		n.Password = getStr(o, "password")
		n.TLS = true
		n.UpMbps = sbInt(o, "up_mbps")
		n.DownMbps = sbInt(o, "down_mbps")
		if ob := sbMap(o, "obfs"); ob != nil {
			n.Obfs = getStr(ob, "type")
			n.ObfsPassword = getStr(ob, "password")
		}
	case "tuic":
		n.Type = model.TypeTUIC
		n.UUID = getStr(o, "uuid")
		n.Password = getStr(o, "password")
		n.CongestionControl = getStr(o, "congestion_control")
		n.UDPRelayMode = getStr(o, "udp_relay_mode")
		n.TLS = true
	case "socks":
		n.Type = model.TypeSocks5
		n.Username = getStr(o, "username")
		n.Password = getStr(o, "password")
	case "http":
		n.Type = model.TypeHTTP
		n.Username = getStr(o, "username")
		n.Password = getStr(o, "password")
		n.TLS = sbBool(o, "tls_enabled")
	}
	if tls := sbMap(o, "tls"); tls != nil {
		n.TLS = sbBool(tls, "enabled")
		n.SNI = getStr(tls, "server_name")
		n.Insecure = sbBool(tls, "insecure")
		n.ALPN = sbStrings(tls, "alpn")
		if u := sbMap(tls, "utls"); u != nil {
			n.Fingerprint = getStr(u, "fingerprint")
		}
		if r := sbMap(tls, "reality"); r != nil && sbBool(r, "enabled") {
			n.Reality = true
			n.PublicKey = getStr(r, "public_key")
			n.ShortID = getStr(r, "short_id")
		}
	}
	if tr := sbMap(o, "transport"); tr != nil {
		n.Network = getStr(tr, "type")
		n.Path = getStr(tr, "path")
		if h := sbMap(tr, "headers"); h != nil {
			n.Host = getStr(h, "Host", "host")
		}
		if n.Path == "" {
			n.Path = getStr(tr, "service_name")
		}
	}
	if n.Name == "" {
		n.Name = n.Server + ":" + strconv.Itoa(n.Port)
	}
	if (n.TLS || n.Reality) && n.SNI == "" {
		n.SNI = n.Server
	}
	return n, true
}
