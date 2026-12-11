package rules

import (
	"embed"
	"path"
	"strings"
)

//go:embed data
var embedded embed.FS

// builtinList 读取内置规则集（rules/ACL4SSR/Clash/xxx.list）。
func builtinList(src string) (string, bool) {
	clean := strings.TrimPrefix(path.Clean(src), "/")
	if !strings.HasPrefix(clean, "rules/") {
		return "", false
	}
	b, err := embedded.ReadFile("data/" + clean)
	if err != nil {
		return "", false
	}
	return string(b), true
}

// builtinINI 读取内置方案（按文件名匹配，忽略 config/ 前缀）。
func builtinINI(name string) (string, string, bool) {
	base := path.Base(strings.TrimSpace(name))
	if base == "" || base == "." || base == "/" {
		return "", "", false
	}
	if !strings.HasSuffix(strings.ToLower(base), ".ini") {
		base += ".ini"
	}
	b, err := embedded.ReadFile("data/config/" + base)
	if err != nil {
		return "", "", false
	}
	return string(b), base, true
}

// listByURL 把 ACL4SSR 远程 URL 映射到内置快照路径。
func listByURL(rawURL string) (string, bool) {
	const prefix = "https://raw.githubusercontent.com/ACL4SSR/ACL4SSR/master/Clash/"
	if !strings.HasPrefix(rawURL, prefix) {
		return "", false
	}
	return builtinList("rules/ACL4SSR/Clash/" + strings.TrimPrefix(rawURL, prefix))
}

// BuiltinINI 对外暴露内置方案读取（供 API 层使用）。
func BuiltinINI(name string) (string, string, bool) { return builtinINI(name) }

// BuiltinList 对外暴露内置规则集读取。
func BuiltinList(src string) (string, bool) { return builtinList(src) }
