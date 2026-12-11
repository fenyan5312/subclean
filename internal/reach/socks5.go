package reach

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
)

// 最小 SOCKS5 客户端（CONNECT），够用且不引第三方依赖。
// 目标地址以域名形式交给代理解析，避免本地 DNS 泄露。

type socks5Dialer struct {
	addr string
	user string
	pass string
}

func (d *socks5Dialer) dialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	var nd net.Dialer
	conn, err := nd.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, fmt.Errorf("连接代理失败: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	if err := d.handshake(conn, addr); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(timeZero)
	return conn, nil
}

func (d *socks5Dialer) handshake(conn net.Conn, target string) error {
	// 1) 方法协商
	methods := []byte{0x00}
	if d.user != "" || d.pass != "" {
		methods = append(methods, 0x02)
	}
	req := []byte{0x05, byte(len(methods))}
	req = append(req, methods...)
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("SOCKS5 协商失败: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("SOCKS5 协商响应失败: %w", err)
	}
	if resp[0] != 0x05 {
		return errors.New("代理不是 SOCKS5")
	}
	switch resp[1] {
	case 0x00:
		// 无需认证
	case 0x02:
		if err := d.auth(conn); err != nil {
			return err
		}
	case 0xFF:
		return errors.New("代理拒绝了认证方式")
	default:
		return fmt.Errorf("代理要求不支持的认证方式: 0x%02x", resp[1])
	}

	// 2) CONNECT
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return fmt.Errorf("目标地址不合法: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("目标端口不合法: %q", portStr)
	}

	buf := []byte{0x05, 0x01, 0x00}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			buf = append(buf, 0x01)
			buf = append(buf, v4...)
		} else {
			buf = append(buf, 0x04)
			buf = append(buf, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return errors.New("目标域名过长")
		}
		buf = append(buf, 0x03, byte(len(host)))
		buf = append(buf, host...)
	}
	p := make([]byte, 2)
	binary.BigEndian.PutUint16(p, uint16(port))
	buf = append(buf, p...)

	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("SOCKS5 CONNECT 发送失败: %w", err)
	}

	head := make([]byte, 4)
	if _, err := io.ReadFull(conn, head); err != nil {
		return fmt.Errorf("SOCKS5 CONNECT 响应失败: %w", err)
	}
	if head[0] != 0x05 {
		return errors.New("SOCKS5 响应版本不匹配")
	}
	if head[1] != 0x00 {
		return fmt.Errorf("SOCKS5 连接被拒绝（code=%d）", head[1])
	}
	// 读掉 BND.ADDR + BND.PORT
	var skip int
	switch head[3] {
	case 0x01:
		skip = 4
	case 0x04:
		skip = 16
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(conn, l); err != nil {
			return err
		}
		skip = int(l[0])
	default:
		return errors.New("SOCKS5 返回了未知地址类型")
	}
	if _, err := io.ReadFull(conn, make([]byte, skip+2)); err != nil {
		return fmt.Errorf("SOCKS5 读取绑定地址失败: %w", err)
	}
	return nil
}

func (d *socks5Dialer) auth(conn net.Conn) error {
	u, p := []byte(d.user), []byte(d.pass)
	if len(u) > 255 || len(p) > 255 {
		return errors.New("SOCKS5 用户名或密码过长")
	}
	buf := []byte{0x01, byte(len(u))}
	buf = append(buf, u...)
	buf = append(buf, byte(len(p)))
	buf = append(buf, p...)
	if _, err := conn.Write(buf); err != nil {
		return fmt.Errorf("SOCKS5 认证发送失败: %w", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("SOCKS5 认证响应失败: %w", err)
	}
	if resp[1] != 0x00 {
		return errors.New("SOCKS5 用户名或密码错误")
	}
	return nil
}
