package parse

import (
	"encoding/base64"
	"strings"
)

var b64Encodings = []*base64.Encoding{
	base64.StdEncoding,
	base64.RawStdEncoding,
	base64.URLEncoding,
	base64.RawURLEncoding,
}

// LooseDecode 尽最大努力解码 base64（标准/URL-safe、带或不带 padding、含空白与 BOM）。
// 成功时返回解码结果；失败返回 ok=false。
func LooseDecode(s string) (string, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "\ufeff")
	if s == "" {
		return "", false
	}
	// 去掉所有空白字符，订阅体里常被折行。
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\n':
			continue
		}
		b.WriteRune(r)
	}
	clean := b.String()

	for _, enc := range b64Encodings {
		if out, err := enc.DecodeString(clean); err == nil {
			return string(out), true
		}
	}
	// 补齐 padding 再试一次标准编码。
	if pad := len(clean) % 4; pad != 0 {
		padded := clean + strings.Repeat("=", 4-pad)
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			if out, err := enc.DecodeString(padded); err == nil {
				return string(out), true
			}
		}
	}
	return "", false
}

// looksBase64 粗判一段文本是否可能是 base64 订阅体。
func looksBase64(s string) bool {
	s = strings.TrimSpace(strings.TrimPrefix(s, "\ufeff"))
	if len(s) < 8 || strings.Contains(s, "://") {
		return false
	}
	allowed := 0
	for _, r := range s {
		switch {
		case r >= 'A' && r <= 'Z', r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			allowed++
		case r == '+', r == '/', r == '=', r == '-', r == '_':
			allowed++
		case r == ' ', r == '\t', r == '\r', r == '\n':
			continue
		default:
			return false
		}
	}
	return allowed > 0 && allowed*10 >= len(s)*9
}
