package rules

import (
	"fmt"
	"strconv"
	"strings"
)

// Group 是一个代理组定义。
type Group struct {
	Name      string   `json:"name"`
	Type      string   `json:"type"`
	Items     []string `json:"items"`
	URL       string   `json:"url,omitempty"`
	Interval  int      `json:"interval,omitempty"`
	Tolerance int      `json:"tolerance,omitempty"`
}

// RuleSet 是一条 ruleset 声明。
type RuleSet struct {
	Group  string
	Source string
}

// INI 是 ACL4SSR 风格方案配置。
type INI struct {
	RuleSets               []RuleSet
	Groups                 []Group
	EnableRuleGenerator    bool
	OverwriteOriginalRules bool
	Warnings               []string
}

var groupTypes = map[string]bool{
	"select": true, "url-test": true, "fallback": true,
	"load-balance": true, "relay": true, "smart": true,
}

// ParseINI 解析 ACL4SSR 风格的 INI 文本。
func ParseINI(content string) (*INI, error) {
	ini := &INI{}
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") ||
			strings.HasPrefix(line, "[") || strings.HasPrefix(line, "//") {
			continue
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		switch key {
		case "ruleset":
			group, src, ok := strings.Cut(value, ",")
			if !ok {
				ini.Warnings = append(ini.Warnings, fmt.Sprintf("第 %d 行 ruleset 缺少来源", i+1))
				continue
			}
			group = strings.TrimSpace(group)
			src = strings.TrimSpace(src)
			if group == "" || src == "" {
				continue
			}
			ini.RuleSets = append(ini.RuleSets, RuleSet{Group: group, Source: src})
		case "custom_proxy_group":
			g, err := parseGroup(value)
			if err != nil {
				ini.Warnings = append(ini.Warnings, fmt.Sprintf("第 %d 行 %v", i+1, err))
				continue
			}
			ini.Groups = append(ini.Groups, *g)
		case "enable_rule_generator":
			ini.EnableRuleGenerator = isTrue(value)
		case "overwrite_original_rules":
			ini.OverwriteOriginalRules = isTrue(value)
		}
	}
	if len(ini.Groups) == 0 {
		return ini, fmt.Errorf("方案中没有 custom_proxy_group 定义")
	}
	return ini, nil
}

func isTrue(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "1", "yes", "on":
		return true
	}
	return false
}

// parseGroup 解析形如：
//
//	♻️ 自动选择`url-test`.*`http://www.gstatic.com/generate_204`300,,50
//	🚀 节点选择`select`[]♻️ 自动选择`[]DIRECT`.*
func parseGroup(value string) (*Group, error) {
	tokens := strings.Split(value, "`")
	if len(tokens) < 2 {
		return nil, fmt.Errorf("custom_proxy_group 格式不正确：%q", value)
	}
	g := &Group{
		Name: strings.TrimSpace(tokens[0]),
		Type: strings.ToLower(strings.TrimSpace(tokens[1])),
	}
	if g.Name == "" {
		return nil, fmt.Errorf("custom_proxy_group 缺少名称")
	}
	if !groupTypes[g.Type] {
		g.Type = "select"
	}
	rest := tokens[2:]

	if g.Type == "url-test" || g.Type == "fallback" || g.Type == "load-balance" {
		items := make([]string, 0, len(rest))
		for _, t := range rest {
			t = strings.TrimSpace(t)
			if t == "" {
				continue
			}
			if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
				g.URL = t
				continue
			}
			if interval, tol, ok := parseInterval(t); ok {
				g.Interval = interval
				g.Tolerance = tol
				continue
			}
			items = append(items, t)
		}
		g.Items = items
	} else {
		items := make([]string, 0, len(rest))
		for _, t := range rest {
			if t = strings.TrimSpace(t); t != "" {
				items = append(items, t)
			}
		}
		g.Items = items
	}
	if g.URL == "" {
		g.URL = "http://www.gstatic.com/generate_204"
	}
	if g.Interval == 0 {
		g.Interval = 300
	}
	return g, nil
}

// parseInterval 识别 `300,,50` / `300` / `300,0,50` 形式。
func parseInterval(s string) (int, int, bool) {
	parts := strings.Split(s, ",")
	if len(parts) < 1 || len(parts) > 3 {
		return 0, 0, false
	}
	interval, err := strconv.Atoi(strings.TrimSpace(parts[0]))
	if err != nil || interval <= 0 || interval > 86400 {
		return 0, 0, false
	}
	tol := 0
	if len(parts) >= 3 {
		if v, err := strconv.Atoi(strings.TrimSpace(parts[len(parts)-1])); err == nil {
			tol = v
		}
	}
	return interval, tol, true
}
