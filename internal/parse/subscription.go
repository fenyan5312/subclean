package parse

import (
	"strconv"
	"strings"

	"subclean/internal/model"
)

// Result 是一次内容解析的产物。
type Result struct {
	Nodes    []model.Node
	Warnings []string
	Format   string // base64 | uri | clash | singbox
	Total    int    // 原始条目数（含解析失败）
	Failed   int    // 解析失败条目数
}

func (r *Result) warn(msg string) {
	if len(r.Warnings) < 50 {
		r.Warnings = append(r.Warnings, msg)
	}
}

// ParseContent 自动识别内容格式并解析。
//
// 识别顺序：base64 → clash yaml → sing-box json → 纯 URI 列表。
func ParseContent(body []byte, src string) Result {
	text := strings.TrimSpace(strings.TrimPrefix(string(body), "\ufeff"))
	res := Result{}

	if text == "" {
		res.warn(sourceLabel(src) + "：内容为空")
		return res
	}

	// 明显是错误页/HTML
	if strings.HasPrefix(strings.ToLower(text), "<!doctype") || strings.HasPrefix(strings.ToLower(text), "<html") {
		res.warn(sourceLabel(src) + "：返回的是 HTML 页面，不是订阅内容")
		return res
	}

	if looksLikeJSON(text) {
		if nodes, err := parseSingboxJSON([]byte(text)); err == nil && len(nodes) > 0 {
			res.Nodes = nodes
			res.Format = "singbox"
			res.Total = len(nodes)
			res.SourceAll(src)
			return res
		}
	}

	if looksLikeClashYAML(text) {
		nodes, err := parseClashYAML([]byte(text))
		if err != nil {
			res.warn(sourceLabel(src) + "：Clash YAML 解析失败：" + err.Error())
			return res
		}
		res.Nodes = nodes
		res.Format = "clash"
		res.Total = len(nodes)
		res.SourceAll(src)
		return res
	}

	// base64 订阅体
	if looksBase64(text) {
		if decoded, ok := LooseDecode(text); ok && looksLikeSubscriptionText(decoded) {
			sub := ParseContent([]byte(decoded), src)
			if sub.Format != "" {
				sub.Format = "base64"
			}
			return sub
		}
	}

	lines := splitLines(text)
	nodes := make([]model.Node, 0, len(lines))
	for i, line := range lines {
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
			continue
		}
		for _, piece := range expandLine(line) {
			res.Total++
			n, err := ParseURI(piece)
			if err != nil {
				res.Failed++
				if res.Failed <= 5 {
					res.warn(sourceLabel(src) + "：第 " + strconv.Itoa(i+1) + " 行解析失败（" + truncate(piece, 60) + "）：" + err.Error())
				}
				continue
			}
			n.Source = src
			nodes = append(nodes, *n)
		}
	}
	res.Nodes = nodes
	res.Format = "uri"
	res.SourceAll(src)
	return res
}

// SourceAll 给所有节点打上来源标记（后续统计用）。
func (r *Result) SourceAll(src string) {
	for i := range r.Nodes {
		if r.Nodes[i].Source == "" {
			r.Nodes[i].Source = src
		}
	}
}

func splitLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	raw := strings.Split(s, "\n")
	out := make([]string, 0, len(raw))
	for _, l := range raw {
		l = strings.TrimSpace(l)
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// 有些订阅一行里塞了多个链接（空格或 | 分隔），这里做二次拆分。
func expandLine(line string) []string {
	if strings.Count(line, "://") <= 1 {
		return []string{line}
	}
	fields := strings.FieldsFunc(line, func(r rune) bool { return r == ' ' || r == '\t' || r == '|' })
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if strings.Contains(f, "://") {
			out = append(out, f)
		}
	}
	if len(out) == 0 {
		return []string{line}
	}
	return out
}

func looksLikeJSON(s string) bool {
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, "{") {
		return false
	}
	return strings.Contains(s, "\"outbounds\"") || strings.Contains(s, "\"proxies\"")
}

func looksLikeClashYAML(s string) bool {
	if strings.HasPrefix(s, "{") {
		return false
	}
	for _, line := range strings.Split(s, "\n") {
		l := strings.TrimSpace(line)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		if strings.HasPrefix(l, "proxies:") {
			return true
		}
		if strings.Contains(l, "://") {
			return false
		}
	}
	return false
}

func looksLikeSubscriptionText(s string) bool {
	return strings.Contains(s, "://") || strings.Contains(s, "proxies:")
}

func sourceLabel(src string) string {
	if src == "" {
		return "来源"
	}
	return src
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
