package policy

import (
	"fmt"
	"sort"
	"strings"

	"subclean/internal/model"
	"subclean/internal/region"
)

// Config 是服务出口策略的输入。
type Config struct {
	Enabled     []string          // 启用的服务 id；空 = 默认集；off/none = 全关
	Egress      map[string]string // 服务 id → us / jp / auto / direct / off
	Lock        bool              // 是否写入 store-selected（由渲染层消费）
	Healthcheck string            // 测速地址；空 = 用本包默认值（gstatic）
}

// Group 是渲染层可直接消费的代理组。
type Group struct {
	Name      string
	Type      string
	Members   []string
	URL       string
	Interval  int
	Tolerance int
}

// Rule 是分流规则。
type Rule struct {
	Type    string
	Payload string
	Group   string
}

// Result 是策略装配结果。
type Result struct {
	Groups   []Group
	Rules    []Rule
	Warnings []string
	Enabled  []string
}

// EnabledIDs 解析启用的服务列表。
func (c Config) EnabledIDs() []string {
	if len(c.Enabled) == 1 {
		switch strings.ToLower(strings.TrimSpace(c.Enabled[0])) {
		case "off", "none", "-":
			return nil
		}
	}
	if len(c.Enabled) == 0 {
		return append([]string(nil), DefaultEnabled...)
	}
	out := make([]string, 0, len(c.Enabled))
	seen := map[string]bool{}
	for _, id := range c.Enabled {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" || seen[id] {
			continue
		}
		if _, ok := ByID(id); !ok {
			continue
		}
		seen[id] = true
		out = append(out, id)
	}
	return out
}

// defaultProbeURL 是策略层内置的测速地址（保持与 ACL4SSR 一致）。
const defaultProbeURL = "http://www.gstatic.com/generate_204"

// probeURL 返回本次装配使用的测速地址。
func probeURL(cfg Config) string {
	if v := strings.TrimSpace(cfg.Healthcheck); v != "" {
		return v
	}
	return defaultProbeURL
}

// Build 生成服务组与规则。nodes 必须是已按目标客户端裁剪过的节点。
func Build(nodes []model.Node, cfg Config) Result {
	var res Result

	// 地区分桶（保持节点原顺序）
	buckets := map[string][]string{}
	for _, n := range nodes {
		code := region.Code(n.Name)
		if code == "" {
			continue
		}
		buckets[code] = append(buckets[code], n.Name)
	}

	enabled := cfg.EnabledIDs()
	if len(enabled) == 0 {
		return res
	}

	// 预计算每个服务可用的地区（按优先级排序）
	type svcPlan struct {
		svc      Service
		regions  []string // 有序、有节点、被允许
		override string
	}
	plans := make([]svcPlan, 0, len(enabled))
	neededRegions := map[string]bool{}

	for _, id := range enabled {
		svc, _ := ByID(id)
		override := strings.ToLower(strings.TrimSpace(cfg.Egress[id]))
		if override == "off" {
			continue
		}
		regions := orderedRegions(svc, buckets)
		if len(regions) == 0 {
			res.Warnings = append(res.Warnings, fmt.Sprintf("%s：没有匹配地区的节点，已跳过", svc.Name))
			continue
		}
		for _, code := range regions {
			neededRegions[code] = true
		}
		plans = append(plans, svcPlan{svc: svc, regions: regions, override: override})
		res.Enabled = append(res.Enabled, svc.ID)
	}

	// 共享地区组
	for _, r := range region.All {
		if !neededRegions[r.Code] {
			continue
		}
		members := buckets[r.Code]
		if len(members) == 0 {
			continue
		}
		res.Groups = append(res.Groups, Group{
			Name:      r.Flag + " " + r.Name,
			Type:      "url-test",
			Members:   members,
			URL:       probeURL(cfg),
			Interval:  600,
			Tolerance: 50,
		})
	}

	// 服务组
	for _, p := range plans {
		svc := p.svc
		mainName := svc.Emoji + " " + svc.Name
		autoName := mainName + " 自动"

		var defaultMember string
		switch p.override {
		case "direct":
			// 不建组，规则直接指向 DIRECT
			for _, r := range serviceRules(svc, "DIRECT") {
				res.Rules = append(res.Rules, r)
			}
			continue
		case "auto":
			if len(p.regions) > 1 {
				defaultMember = autoName
			}
		}
		if defaultMember == "" {
			if p.override != "" && p.override != "auto" {
				if idx := indexOf(p.regions, p.override); idx >= 0 {
					defaultMember = regionGroupName(p.override)
				} else {
					info, _ := region.ByCode(p.override)
					name := p.override
					if info.Name != "" {
						name = info.Name
					}
					if !svc.SupportsRegion(p.override) {
						res.Warnings = append(res.Warnings, fmt.Sprintf("%s：%s 为禁选地区，已回退到 %s", svc.Name, name, regionName(p.regions[0])))
					} else {
						res.Warnings = append(res.Warnings, fmt.Sprintf("%s：%s 没有可用节点，已回退到 %s", svc.Name, name, regionName(p.regions[0])))
					}
				}
			}
		}
		if defaultMember == "" {
			defaultMember = regionGroupName(p.regions[0])
		}

		// 自动组：按地区优先级铺平的 fallback
		if len(p.regions) > 1 {
			var flat []string
			for _, code := range p.regions {
				flat = append(flat, buckets[code]...)
			}
			res.Groups = append(res.Groups, Group{
				Name:      autoName,
				Type:      "fallback",
				Members:   flat,
				URL:       probeURL(cfg),
				Interval:  600,
				Tolerance: 50,
			})
		}

		// 主组：默认出口排第一（Clash select 以第一个为默认）
		members := []string{defaultMember}
		for _, code := range p.regions {
			name := regionGroupName(code)
			if name != defaultMember {
				members = append(members, name)
			}
		}
		if len(p.regions) > 1 && defaultMember != autoName {
			members = append(members, autoName)
		}
		members = append(members, "DIRECT")

		res.Groups = append(res.Groups, Group{
			Name:    mainName,
			Type:    "select",
			Members: members,
		})
		for _, r := range serviceRules(svc, mainName) {
			res.Rules = append(res.Rules, r)
		}
	}
	SortRulesBySpecificity(res.Rules)
	return res
}

func serviceRules(svc Service, group string) []Rule {
	out := make([]Rule, 0, len(svc.Domains)+len(svc.Keywords))
	for _, d := range svc.Domains {
		out = append(out, Rule{Type: "DOMAIN-SUFFIX", Payload: d, Group: group})
	}
	for _, k := range svc.Keywords {
		out = append(out, Rule{Type: "DOMAIN-KEYWORD", Payload: k, Group: group})
	}
	return out
}

// orderedRegions 返回服务允许且有节点的地区，按优先级排序。
func orderedRegions(svc Service, buckets map[string][]string) []string {
	allowed := map[string]bool{}
	if len(svc.Regions) > 0 {
		for _, c := range svc.Regions {
			allowed[strings.ToLower(c)] = true
		}
	}
	for _, c := range svc.Exclude {
		delete(allowed, strings.ToLower(c))
	}

	has := func(code string) bool {
		return len(buckets[code]) > 0
	}
	permitted := func(code string) bool {
		if len(svc.Exclude) > 0 {
			for _, e := range svc.Exclude {
				if strings.EqualFold(e, code) {
					return false
				}
			}
		}
		if len(svc.Regions) == 0 {
			return true
		}
		return allowed[code]
	}

	var out []string
	seen := map[string]bool{}
	for _, code := range svc.Priority {
		code = strings.ToLower(code)
		if seen[code] || !has(code) || !permitted(code) {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	// 其余允许地区按地区表顺序补齐
	for _, r := range region.All {
		code := r.Code
		if seen[code] || !has(code) || !permitted(code) {
			continue
		}
		seen[code] = true
		out = append(out, code)
	}
	return out
}

func regionGroupName(code string) string {
	if info, ok := region.ByCode(code); ok {
		return info.Flag + " " + info.Name
	}
	return strings.ToUpper(code)
}

func regionName(code string) string {
	if info, ok := region.ByCode(code); ok {
		return info.Flag + " " + info.Name
	}
	return strings.ToUpper(code)
}

func indexOf(list []string, v string) int {
	for i, it := range list {
		if strings.EqualFold(it, v) {
			return i
		}
	}
	return -1
}

// RegionStats 返回按地区统计的节点数（供 UI 展示）。
func RegionStats(nodes []model.Node) map[string]int {
	out := map[string]int{}
	for _, n := range nodes {
		if code := region.Code(n.Name); code != "" {
			out[code]++
		}
	}
	return out
}

// SortedRegions 返回按节点数降序的地区列表。
func SortedRegions(nodes []model.Node) []string {
	stats := RegionStats(nodes)
	codes := make([]string, 0, len(stats))
	for c := range stats {
		codes = append(codes, c)
	}
	sort.Slice(codes, func(i, j int) bool {
		if stats[codes[i]] != stats[codes[j]] {
			return stats[codes[i]] > stats[codes[j]]
		}
		return codes[i] < codes[j]
	})
	return codes
}
