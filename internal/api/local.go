package api

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// nodeSchemes 是节点直链协议前缀（这些来源不需要补 http://）。
var nodeSchemes = []string{
	"ss://", "ssr://", "vmess://", "vless://", "trojan://",
	"hysteria2://", "hy2://", "tuic://", "socks5://", "socks://",
	"anytls://", "wireguard://", "hysteria://",
}

// localEndpointRe 匹配「主机:端口[/路径]」这种没写协议的本地地址。
var localEndpointRe = regexp.MustCompile(`^([A-Za-z0-9._\-]+|\[[0-9A-Fa-f:]+\]):\d{1,5}(/.*)?$`)

// NormalizeSource 把用户粘贴的来源补全成合法形式。
//
// 支持的简写：
//   - 127.0.0.1:25500/sub?token=x   → http://127.0.0.1:25500/sub?token=x
//   - localhost:8080/sub            → http://localhost:8080/sub
//   - 192.168.1.30:9000/sub         → http://192.168.1.30:9000/sub
//   - C:\subs\list.txt              → file:///C:/subs/list.txt
//   - /home/me/subs.txt             → file:///home/me/subs.txt
func NormalizeSource(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "file://") {
		return s
	}
	for _, p := range nodeSchemes {
		if strings.HasPrefix(lower, p) {
			return s
		}
	}
	if isWindowsPath(s) {
		return "file:///" + strings.ReplaceAll(s, "\\", "/")
	}
	if strings.HasPrefix(s, "/") {
		return "file://" + s
	}
	if looksLikeLocalEndpoint(s) {
		return "http://" + s
	}
	return s
}

// IsFileSource 判断来源是否是本地文件。
func IsFileSource(s string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(s)), "file://")
}

func isWindowsPath(s string) bool {
	if len(s) < 3 {
		return false
	}
	c := s[0]
	drive := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
	return drive && s[1] == ':' && (s[2] == '\\' || s[2] == '/')
}

func looksLikeLocalEndpoint(s string) bool {
	if !localEndpointRe.MatchString(s) {
		return false
	}
	host := s[:strings.Index(s, ":")]
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if strings.Contains(host, ".") {
		return true
	}
	return false
}

// LocalPathOf 把 file:// 来源还原成本机路径。
func LocalPathOf(src string) (string, error) {
	s := strings.TrimSpace(src)
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "file://") {
		s = s[len("file://"):]
	}
	// file:///C:/x → /C:/x，去掉 Windows 盘符前的斜杠
	if len(s) >= 3 && s[0] == '/' && isWindowsPath(s[1:]) {
		s = s[1:]
	}
	s = filepath.FromSlash(s)
	if s == "" {
		return "", fmt.Errorf("本地文件路径为空")
	}
	return s, nil
}

// ReadLocalSource 读取本地订阅文件（上限 max 字节）。
func ReadLocalSource(src string, max int64) ([]byte, string, error) {
	path, err := LocalPathOf(src)
	if err != nil {
		return nil, "", err
	}
	info, err := os.Stat(path)
	if err != nil {
		return nil, path, fmt.Errorf("本地文件不可读：%v", err)
	}
	if info.IsDir() {
		return nil, path, fmt.Errorf("这是一个目录，不是订阅文件：%s", path)
	}
	if max > 0 && info.Size() > max {
		return nil, path, fmt.Errorf("本地文件超过 %d 字节上限：%s", max, path)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, path, fmt.Errorf("读取本地文件失败：%v", err)
	}
	return body, path, nil
}

// ExtractSubscriptionList 判断一段内容是「订阅清单」还是一份订阅本身。
//
// 判定很保守：每一行都必须是非注释的 http(s) 地址，至少 1 行、最多 50 行。
// 命中时返回清单，用于本地聚合多种订阅（一个文件/接口里列出多条订阅地址）。
func ExtractSubscriptionList(body []byte) []string {
	if len(body) == 0 || len(body) > 1<<20 {
		return nil
	}
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	var urls []string
	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") || strings.HasPrefix(line, ";") {
			continue
		}
		lower := strings.ToLower(line)
		if !strings.HasPrefix(lower, "http://") && !strings.HasPrefix(lower, "https://") {
			return nil
		}
		urls = append(urls, line)
	}
	if len(urls) == 0 || len(urls) > 50 {
		return nil
	}
	return urls
}
