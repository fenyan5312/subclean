package rules

import (
	"context"
	"fmt"
	"strings"
	"sync"

	"subclean/internal/fetch"
)

// Rule 是归一化后的一条分流规则。
type Rule struct {
	Type    string `json:"type"`
	Payload string `json:"payload"`
	Group   string `json:"group"`
	Extra   string `json:"extra,omitempty"` // 例如 no-resolve
	Source  string `json:"-"`               // 规则集来源（大规则集转 provider 用）
}

// Key 用于去重。
func (r Rule) Key() string { return strings.ToUpper(r.Type) + "|" + strings.ToLower(r.Payload) }

// Plan 是渲染层消费的最终方案。
type Plan struct {
	Groups   []Group
	Rules    []Rule
	Warnings []string
	Stale    bool
	Origin   string // 方案来源描述
}

// RuleTypeSupported 判断规则类型能否进入渲染。
var ruleTypeSupported = map[string]bool{
	"DOMAIN": true, "DOMAIN-SUFFIX": true, "DOMAIN-KEYWORD": true, "DOMAIN-REGEX": true,
	"IP-CIDR": true, "IP-CIDR6": true, "GEOIP": true, "SRC-IP-CIDR": true,
	"DST-PORT": true, "PROCESS-NAME": true, "MATCH": true,
}

// ParseRuleList 解析 Clash 风格的规则列表文本。
func ParseRuleList(text string) []Rule {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	out := make([]Rule, 0, len(lines))
	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "//") {
			continue
		}
		if i := strings.Index(line, "#"); i > 0 && !strings.Contains(line[:i], ",") {
			line = strings.TrimSpace(line[:i])
		}
		parts := strings.Split(line, ",")
		if len(parts) < 2 {
			continue
		}
		typ := strings.ToUpper(strings.TrimSpace(parts[0]))
		payload := strings.TrimSpace(parts[1])
		if payload == "" {
			continue
		}
		extra := ""
		if len(parts) >= 3 {
			extra = strings.TrimSpace(parts[2])
		}
		if !ruleTypeSupported[typ] {
			continue
		}
		out = append(out, Rule{Type: typ, Payload: payload, Extra: extra})
	}
	return out
}

// Builder 组合 INI + 规则来源，产出 Plan。
type Builder struct {
	Loader *Loader
}

// Build 按 INI 顺序装配方案，缺失的规则集降级并记录 warning。
func (b *Builder) Build(ctx context.Context, ini *INI) (*Plan, error) {
	plan := &Plan{Groups: ini.Groups}
	plan.Warnings = append(plan.Warnings, ini.Warnings...)

	groupSet := make(map[string]bool, len(ini.Groups))
	for _, g := range ini.Groups {
		groupSet[g.Name] = true
	}
	firstGroup := ""
	if len(ini.Groups) > 0 {
		firstGroup = ini.Groups[0].Name
	}

	// 并发加载所有非内联来源
	type loadItem struct {
		loaded Loaded
		rules  []Rule
		err    error
	}
	results := make(map[string]*loadItem)
	unique := make(map[string]bool)
	for _, rs := range ini.RuleSets {
		if strings.HasPrefix(rs.Source, "[]") {
			continue
		}
		unique[rs.Source] = true
	}
	var mu sync.Mutex
	sem := make(chan struct{}, 6)
	var wg sync.WaitGroup
	for src := range unique {
		wg.Add(1)
		go func(src string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			rules, loaded, err := b.Loader.ParsedRules(ctx, src)
			mu.Lock()
			results[src] = &loadItem{loaded: loaded, rules: rules, err: err}
			mu.Unlock()
		}(src)
	}
	wg.Wait()

	seen := make(map[string]bool, 4096)
	appendRule := func(r Rule, group, source string) {
		group = strings.TrimSpace(group)
		if group == "" {
			group = firstGroup
		}
		if !groupSet[group] {
			if firstGroup == "" {
				return
			}
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("规则组 %q 未定义，已归入 %q", group, firstGroup))
			group = firstGroup
		}
		r.Group = group
		r.Source = source
		if k := r.Key(); seen[k] {
			return
		} else {
			seen[k] = true
		}
		plan.Rules = append(plan.Rules, r)
	}

	hasFinal := false
	for _, rs := range ini.RuleSets {
		src := rs.Source
		group := rs.Group

		// 内联规则：[]GEOIP,CN / []FINAL / []DOMAIN-SUFFIX,x
		if strings.HasPrefix(src, "[]") {
			body := strings.TrimPrefix(src, "[]")
			body = strings.TrimSpace(body)
			if body == "" {
				continue
			}
			if strings.EqualFold(body, "FINAL") || strings.EqualFold(body, "MATCH") {
				appendRule(Rule{Type: "MATCH"}, group, src)
				hasFinal = true
				continue
			}
			parts := strings.Split(body, ",")
			typ := strings.ToUpper(strings.TrimSpace(parts[0]))
			payload := ""
			extra := ""
			if len(parts) > 1 {
				payload = strings.TrimSpace(parts[1])
			}
			if len(parts) > 2 {
				extra = strings.TrimSpace(parts[2])
			}
			if typ == "GEOIP" && payload == "LAN" {
				appendRule(Rule{Type: "GEOIP", Payload: "LAN"}, group, src)
				continue
			}
			if !ruleTypeSupported[typ] || payload == "" {
				continue
			}
			appendRule(Rule{Type: typ, Payload: payload, Extra: extra}, group, src)
			continue
		}

		item := results[src]
		if item == nil || item.err != nil {
			msg := "规则集加载失败"
			if item != nil && item.err != nil {
				msg = item.err.Error()
			}
			plan.Warnings = append(plan.Warnings, fmt.Sprintf("%s：%s", fetch.HostOf(src), msg))
			continue
		}
		if item.loaded.Stale {
			plan.Stale = true
		}
		if item.loaded.Origin == "embed" && fetch.IsHTTP(src) {
			plan.Warnings = append(plan.Warnings, "在线规则不可达，已使用内置快照："+fetch.HostOf(src))
		}
		for _, r := range item.rules {
			appendRule(r, group, src)
		}
	}

	// 兜底
	if !hasFinal && len(ini.Groups) > 0 {
		finalGroup := ini.Groups[0].Name
		for _, g := range ini.Groups {
			if strings.Contains(g.Name, "漏网之鱼") || strings.Contains(g.Name, "兜底") {
				finalGroup = g.Name
				break
			}
		}
		plan.Rules = append(plan.Rules, Rule{Type: "MATCH", Group: finalGroup})
	}

	// 组内引用体检：剔除不存在的组引用
	for i := range plan.Groups {
		items := make([]string, 0, len(plan.Groups[i].Items))
		for _, it := range plan.Groups[i].Items {
			if strings.HasPrefix(it, "[]") {
				target := strings.TrimPrefix(it, "[]")
				if groupSet[target] || isBuiltinTarget(target) {
					items = append(items, "[]"+target)
				} else {
					plan.Warnings = append(plan.Warnings, fmt.Sprintf("组 %q 引用了不存在的组 %q，已忽略", plan.Groups[i].Name, target))
				}
				continue
			}
			items = append(items, it)
		}
		plan.Groups[i].Items = items
	}

	if len(plan.Rules) == 0 {
		return plan, fmt.Errorf("方案没有任何可用规则")
	}
	return plan, nil
}

func isBuiltinTarget(s string) bool {
	switch strings.ToUpper(s) {
	case "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE":
		return true
	}
	return false
}
