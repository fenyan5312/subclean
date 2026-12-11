package doctor

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"time"
)

// 最小 STUN Binding 客户端：用于判断 WebRTC 是否能绕过代理直连拿到公网 IP。

func stunPublicIP(ctx context.Context, server string, timeout time.Duration) (string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", server)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	deadline := time.Now().Add(timeout)
	_ = conn.SetDeadline(deadline)

	txID := make([]byte, 12)
	if _, err := rand.Read(txID); err != nil {
		return "", err
	}
	req := make([]byte, 20)
	binary.BigEndian.PutUint16(req[0:2], 0x0001) // Binding Request
	binary.BigEndian.PutUint16(req[2:4], 0)      // length
	binary.BigEndian.PutUint32(req[4:8], 0x2112A442)
	copy(req[8:20], txID)

	if _, err := conn.Write(req); err != nil {
		return "", err
	}
	resp := make([]byte, 1500)
	n, err := conn.Read(resp)
	if err != nil {
		return "", err
	}
	if n < 20 {
		return "", fmt.Errorf("STUN 响应过短")
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0x0101 {
		return "", fmt.Errorf("STUN 响应类型异常")
	}
	length := int(binary.BigEndian.Uint16(resp[2:4]))
	if 20+length > n {
		length = n - 20
	}
	attrs := resp[20 : 20+length]
	for len(attrs) >= 4 {
		typ := binary.BigEndian.Uint16(attrs[0:2])
		alen := int(binary.BigEndian.Uint16(attrs[2:4]))
		if 4+alen > len(attrs) {
			break
		}
		val := attrs[4 : 4+alen]
		switch typ {
		case 0x0020: // XOR-MAPPED-ADDRESS
			if ip := parseXorMapped(val, txID); ip != "" {
				return ip, nil
			}
		case 0x0001: // MAPPED-ADDRESS
			if ip := parseMapped(val); ip != "" {
				return ip, nil
			}
		}
		pad := (4 - alen%4) % 4
		if 4+alen+pad > len(attrs) {
			break
		}
		attrs = attrs[4+alen+pad:]
	}
	return "", fmt.Errorf("STUN 响应中没有地址")
}

func parseXorMapped(v []byte, txID []byte) string {
	if len(v) < 8 {
		return ""
	}
	family := v[1]
	port := binary.BigEndian.Uint16(v[2:4]) ^ 0x2112
	_ = port
	switch family {
	case 0x01:
		if len(v) < 8 {
			return ""
		}
		ip := make(net.IP, 4)
		copy(ip, v[4:8])
		magic := []byte{0x21, 0x12, 0xA4, 0x42}
		for i := 0; i < 4; i++ {
			ip[i] ^= magic[i]
		}
		return ip.String()
	case 0x02:
		if len(v) < 20 {
			return ""
		}
		ip := make(net.IP, 16)
		copy(ip, v[4:20])
		magic := make([]byte, 16)
		copy(magic, []byte{0x21, 0x12, 0xA4, 0x42})
		copy(magic[4:], txID)
		for i := 0; i < 16; i++ {
			ip[i] ^= magic[i]
		}
		return ip.String()
	}
	return ""
}

func parseMapped(v []byte) string {
	if len(v) < 8 {
		return ""
	}
	switch v[1] {
	case 0x01:
		return net.IP(v[4:8]).String()
	case 0x02:
		if len(v) >= 20 {
			return net.IP(v[4:20]).String()
		}
	}
	return ""
}

// checkWebRTC 用 STUN 探测 UDP 出口，判断 WebRTC 是否能绕过代理拿到本机公网 IP。
// 与代理出口一致 → 没有泄露；不一致 → UDP 很可能在直连。
func checkWebRTC(ctx context.Context, timeout time.Duration, exitIP string) Check {
	servers := []string{"stun.cloudflare.com:3478", "stun.l.google.com:19302"}
	var lastErr error
	for _, srv := range servers {
		ip, err := stunPublicIP(ctx, srv, timeout)
		if err != nil {
			lastErr = err
			continue
		}
		if exitIP == "" {
			return Check{"出口", "WebRTC 泄露", StatusWarn, "STUN 出口 " + ip + "，但未取得代理出口 IP，无法比对"}
		}
		if ip == exitIP {
			return Check{"出口", "WebRTC 泄露", StatusOK, "STUN 出口 " + ip + " 与代理出口一致"}
		}
		return Check{"出口", "WebRTC 泄露", StatusFail, "STUN 出口 " + ip + " 与代理出口 " + exitIP + " 不一致，UDP 可能直连"}
	}
	if lastErr != nil {
		return Check{"出口", "WebRTC 泄露", StatusSkip, "STUN 探测失败：" + lastErr.Error()}
	}
	return Check{"出口", "WebRTC 泄露", StatusSkip, "没有可用的 STUN 服务器"}
}
