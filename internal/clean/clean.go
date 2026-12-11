// Package clean 实现订阅清洗管线：有效性 → 去重 → 包含 → 排除 → 重命名 → emoji → 唯一化 → 排序。
package clean

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"subclean/internal/model"
)

// RenameRule 是一条重命名规则。
type RenameRule struct {
	Pattern *regexp.Regexp
	Replace string
	Raw     string
}

// Options 控制清洗行为。
type Options struct {
	Include       []string
	Exclude       []string
	Rename        []RenameRule
	Emoji         bool
	Sort          bool
	Dedupe        bool
	FilterInvalid bool
	UniqueName    bool
	AppendType    bool
}

// Stats 是清洗过程的逐项计数。
type Stats struct {
	Input              int `json:"input"`
	Kept               int `json:"kept"`
	DroppedInvalid     int `json:"dropped_invalid"`
	DroppedInclude     int `json:"dropped_include"`
	DroppedExclude     int `json:"dropped_exclude"`
	Deduped            int `json:"deduped"`
	Renamed            int `json:"renamed"`
	EmojiTagged        int `json:"emoji_tagged"`
	RenamedUnique      int `json:"renamed_unique"`
}

// SplitFilters 把用户输入拆成多条正则源。
// 逗号/换行视为分隔符；单独的 | 被视为正则候选（`香港|日本` 与拆开等价）。
func SplitFilters(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '\n' || r == ';' || r == '，' })
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// CompileFilters 把正则源编译成匹配器；编译失败时退化为字面量匹配。
func CompileFilters(srcs []string) []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(srcs))
	for _, s := range srcs {
		re, err := regexp.Compile("(?i)" + s)
		if err != nil {
			re = regexp.MustCompile("(?i)" + regexp.QuoteMeta(s))
		}
		out = append(out, re)
	}
	return out
}

// ParseRename 解析 `原名称@新名称` 形式的重命名规则，多条用反引号或换行分隔。
func ParseRename(s string) ([]RenameRule, []string) {
	var rules []RenameRule
	var warnings []string
	if strings.TrimSpace(s) == "" {
		return nil, nil
	}
	s = strings.ReplaceAll(s, "\r\n", "\n")
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '`' || r == '\n' })
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		idx := strings.LastIndexByte(p, '@')
		if idx <= 0 || idx == len(p)-1 {
			warnings = append(warnings, "重命名规则格式应为「原名称@新名称」："+p)
			continue
		}
		pattern, replace := p[:idx], p[idx+1:]
		re, err := regexp.Compile(pattern)
		if err != nil {
			re = regexp.MustCompile(regexp.QuoteMeta(pattern))
		}
		rules = append(rules, RenameRule{Pattern: re, Replace: replace, Raw: p})
	}
	return rules, warnings
}

// Apply 执行清洗管线。
func Apply(nodes []model.Node, opt Options) ([]model.Node, Stats) {
	st := Stats{Input: len(nodes)}
	include := CompileFilters(opt.Include)
	exclude := CompileFilters(opt.Exclude)

	// ① 有效性
	out := make([]model.Node, 0, len(nodes))
	for _, n := range nodes {
		if opt.FilterInvalid && !n.Valid() {
			st.DroppedInvalid++
			continue
		}
		out = append(out, n.Clone())
	}

	// ② 去重
	if opt.Dedupe {
		seen := make(map[string]bool, len(out))
		deduped := out[:0]
		for _, n := range out {
			k := n.Key()
			if seen[k] {
				st.Deduped++
				continue
			}
			seen[k] = true
			deduped = append(deduped, n)
		}
		out = deduped
	}

	// ③ 包含（命中任一保留）
	if len(include) > 0 {
		kept := out[:0]
		for _, n := range out {
			if matchAny(include, n.Name) {
				kept = append(kept, n)
			} else {
				st.DroppedInclude++
			}
		}
		out = kept
	}

	// ④ 排除
	if len(exclude) > 0 {
		kept := out[:0]
		for _, n := range out {
			if matchAny(exclude, n.Name) {
				st.DroppedExclude++
			} else {
				kept = append(kept, n)
			}
		}
		out = kept
	}

	// ⑤ 重命名
	if len(opt.Rename) > 0 {
		for i := range out {
			name := out[i].Name
			changed := false
			for _, rule := range opt.Rename {
				if rule.Pattern.MatchString(name) {
					name = rule.Pattern.ReplaceAllString(name, rule.Replace)
					changed = true
				}
			}
			if changed {
				out[i].Name = strings.TrimSpace(name)
				st.Renamed++
			}
		}
	}

	// ⑥ emoji
	if opt.Emoji {
		for i := range out {
			if startsWithEmoji(out[i].Name) {
				continue
			}
			if flag := RegionFlag(out[i].Name); flag != "" {
				out[i].Name = flag + " " + out[i].Name
				st.EmojiTagged++
			}
		}
	}

	// ⑦ 协议后缀
	if opt.AppendType {
		for i := range out {
			suffix := " [" + strings.ToUpper(out[i].Type) + "]"
			if !strings.HasSuffix(out[i].Name, suffix) {
				out[i].Name += suffix
			}
		}
	}

	// ⑧ 名称唯一化（mihomo 要求 proxy 名唯一）
	if opt.UniqueName {
		used := make(map[string]int, len(out))
		for i := range out {
			name := strings.TrimSpace(out[i].Name)
			if name == "" {
				name = out[i].Server + ":" + strconv.Itoa(out[i].Port)
			}
			if cnt, ok := used[name]; ok {
				cnt++
				used[name] = cnt
				candidate := name + " " + strconv.Itoa(cnt)
				for {
					if _, clash := used[candidate]; !clash {
						break
					}
					cnt++
					used[name] = cnt
					candidate = name + " " + strconv.Itoa(cnt)
				}
				used[candidate] = 1
				name = candidate
				st.RenamedUnique++
			} else {
				used[name] = 1
			}
			out[i].Name = name
		}
	}

	// ⑨ 排序（按最终展示名，数字按数值比较）
	if opt.Sort {
		sort.SliceStable(out, func(i, j int) bool { return naturalLess(out[i].Name, out[j].Name) })
	}

	st.Kept = len(out)
	return out, st
}

func matchAny(res []*regexp.Regexp, name string) bool {
	for _, re := range res {
		if re.MatchString(name) {
			return true
		}
	}
	return false
}

// naturalLess 做自然序比较：node2 < node10。
func naturalLess(a, b string) bool {
	ai, bi := 0, 0
	for ai < len(a) && bi < len(b) {
		ca, cb := a[ai], b[bi]
		if isDigit(ca) && isDigit(cb) {
			as, ae := digitRun(a, ai)
			bs, be := digitRun(b, bi)
			an, _ := strconv.ParseUint(as, 10, 64)
			bn, _ := strconv.ParseUint(bs, 10, 64)
			if an != bn {
				return an < bn
			}
			ai, bi = ae, be
			continue
		}
		if ca != cb {
			return ca < cb
		}
		ai++
		bi++
	}
	return len(a) < len(b)
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func digitRun(s string, i int) (string, int) {
	j := i
	for j < len(s) && isDigit(s[j]) {
		j++
	}
	return s[i:j], j
}
