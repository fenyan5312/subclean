package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"

	"subclean/internal/clean"
	"subclean/internal/emit"
	"subclean/internal/fetch"
	"subclean/internal/model"
	"subclean/internal/parse"
	"subclean/internal/policy"
	"subclean/internal/rules"
)

// APIError 是带 HTTP 状态码的业务错误。
type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return e.Message }

func badRequest(msg string) *APIError { return &APIError{Status: 400, Message: msg} }
func noNodes(msg string) *APIError    { return &APIError{Status: 422, Message: msg} }
func upstream(msg string) *APIError   { return &APIError{Status: 502, Message: msg} }
func internal(msg string) *APIError   { return &APIError{Status: 500, Message: msg} }

// Params 是 /sub 与 /api/convert 的公共参数。
type Params struct {
	Target     string
	URL        string
	Config     string
	Include    string
	Exclude    string
	Rename     string
	Filename   string
	Ver        string
	Emoji      bool
	UDP        bool
	TFO        bool
	Sort       bool
	AppendType bool
	SCV        bool
	FDN        bool
	Expand     bool
	List       bool
	Insert     bool
	NewName    bool

	// 健康检查（测速）地址。留空表示用内置优化默认；google 表示 ACL4SSR 原版行为。
	Healthcheck string

	// 安全与一致性
	DNS         bool
	FakeIP      bool
	NoIPv6      bool
	Sniff       bool
	NTP         bool
	Fingerprint bool
	AILock      bool

	// 服务出口
	Services string
	Egress   map[string]string
}

func boolParam(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// ParseParams 从 query 解析参数（POST JSON 也会转成 url.Values 复用）。
func ParseParams(q url.Values) Params {
	return Params{
		Target:      strings.TrimSpace(q.Get("target")),
		URL:         q.Get("url"),
		Config:      strings.TrimSpace(q.Get("config")),
		Include:     q.Get("include"),
		Exclude:     q.Get("exclude"),
		Rename:      q.Get("rename"),
		Filename:    strings.TrimSpace(q.Get("filename")),
		Ver:         strings.TrimSpace(q.Get("ver")),
		Emoji:       boolParam(q.Get("emoji")),
		UDP:         boolParam(q.Get("udp")),
		TFO:         boolParam(q.Get("tfo")),
		Sort:        boolParam(q.Get("sort")),
		AppendType:  boolParam(q.Get("append_type")),
		SCV:         boolParam(q.Get("scv")),
		FDN:         boolParam(q.Get("fdn")),
		Expand:      boolParam(q.Get("expand")),
		List:        boolParam(q.Get("list")),
		Insert:      boolParam(q.Get("insert")),
		NewName:     boolParam(q.Get("new_name")),
		Healthcheck: strings.TrimSpace(q.Get("healthcheck")),

		DNS:         boolDefault(q, "dns", true),
		FakeIP:      boolDefault(q, "fakeip", true),
		NoIPv6:      boolDefault(q, "noipv6", true),
		Sniff:       boolDefault(q, "sniff", true),
		NTP:         boolDefault(q, "ntp", true),
		Fingerprint: boolDefault(q, "fp", true),
		AILock:      boolDefault(q, "ailock", false),

		Services: q.Get("services"),
		Egress:   parseEgress(q),
	}
}

// boolDefault 在参数缺省时返回默认值（用于「默认开启」的硬化项）。
func boolDefault(q url.Values, key string, def bool) bool {
	if _, ok := q[key]; !ok {
		return def
	}
	return boolParam(q.Get(key))
}

// parseEgress 读取 egress.<service>=<region|auto|direct|off>。
func parseEgress(q url.Values) map[string]string {
	out := map[string]string{}
	for _, svc := range policy.Services {
		if v := strings.TrimSpace(q.Get("egress." + svc.ID)); v != "" {
			out[svc.ID] = strings.ToLower(v)
		}
	}
	return out
}

// 健康检查地址默认值与兼容值。
//
// 默认用 Cloudflare 的 204 端点：全球 anycast、国内可达、走 HTTPS（避免 80 端口被运营商劫持），
// 也不再依赖 Google。要回到 ACL4SSR 原版行为传 healthcheck=google。
const (
	defaultHealthcheck = "https://cp.cloudflare.com/generate_204"
	googleHealthcheck  = "http://www.gstatic.com/generate_204"
	cnHealthcheck      = "http://connect.rom.miui.com/generate_204"
)

// ResolveHealthcheck 把 healthcheck 参数归一成具体 URL；返回空串表示保留方案自带地址。
func ResolveHealthcheck(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "default", "auto", "cloudflare", "cf":
		return defaultHealthcheck
	case "google", "gstatic", "legacy", "acl4ssr":
		return googleHealthcheck
	case "cn", "miui", "domestic":
		return cnHealthcheck
	case "keep", "preset", "off", "none":
		return ""
	}
	v := strings.TrimSpace(raw)
	if strings.HasPrefix(v, "http://") || strings.HasPrefix(v, "https://") {
		return v
	}
	return defaultHealthcheck
}

// applyHealthcheck 把测速地址写进所有需要探活的策略组（url-test / fallback / load-balance）。
func applyHealthcheck(plan *rules.Plan, healthcheckURL string) {
	if plan == nil || healthcheckURL == "" {
		return
	}
	for i := range plan.Groups {
		switch plan.Groups[i].Type {
		case "url-test", "fallback", "load-balance":
			plan.Groups[i].URL = healthcheckURL
		}
	}
}

// SplitSources 拆分来源（换行 / 竖线 / 制表符 / 空格）。
//
// 本地路径（`C:\a b\x.txt`、`/home/me/a b.txt`）里的空格不会被当成分隔符，
// 否则带空格的目录无法导入。
func SplitSources(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	out := make([]string, 0, 8)
	add := func(v string) {
		if v = NormalizeSource(v); v != "" {
			out = append(out, v)
		}
	}
	for _, line := range strings.Split(s, "\n") {
		for _, part := range strings.Split(line, "|") {
			part = strings.TrimSpace(strings.ReplaceAll(part, "\t", " "))
			if part == "" {
				continue
			}
			if isWindowsPath(part) || strings.HasPrefix(part, "/") || strings.HasPrefix(strings.ToLower(part), "file://") {
				add(part)
				continue
			}
			for _, f := range strings.Fields(part) {
				add(f)
			}
		}
	}
	return out
}

func validSource(s string) bool {
	l := strings.ToLower(s)
	if strings.HasPrefix(l, "file://") {
		return true
	}
	for _, p := range nodeSchemes {
		if strings.HasPrefix(l, p) {
			return true
		}
	}
	return fetch.IsHTTP(s)
}

// Stats 是本次转换的完整统计。
type Stats struct {
	Sources        int         `json:"sources"`
	SourcesFailed  int         `json:"sources_failed"`
	Parsed         int         `json:"parsed"`
	Clean          clean.Stats `json:"clean"`
	Final          int         `json:"final"`
	Milliseconds   int64       `json:"ms"`
	RuleCacheStale bool        `json:"rule_cache_stale"`
	Warnings       []string    `json:"warnings,omitempty"`
}

// Convert 执行完整转换流程。
func (s *Server) Convert(ctx context.Context, p Params, baseURL string) (emit.Result, Stats, error) {
	var stats Stats

	canonical, ok := emit.NormalizeTarget(p.Target)
	if !ok {
		return emit.Result{}, stats, badRequest("请选择支持的客户端格式。")
	}
	_ = canonical

	sources := SplitSources(p.URL)
	if len(sources) == 0 {
		return emit.Result{}, stats, badRequest("请先添加订阅链接，或点击「试用示例」。")
	}
	if len(sources) > 64 {
		return emit.Result{}, stats, badRequest("一次最多添加 64 个订阅或节点。")
	}
	for _, src := range sources {
		if !validSource(src) {
			return emit.Result{}, stats, badRequest("请填写有效的订阅 URL 或节点链接，每行一个。")
		}
	}
	stats.Sources = len(sources)

	// 1) 来源预处理：本地文件读盘；文件/接口返回的「订阅清单」展开成多条订阅
	inline := map[string][]byte{}      // file:// → 内容
	inlineLabel := map[string]string{} // file:// → 展示名
	listSources := map[string]bool{}   // 这一条本身是清单，不直接解析
	seen := map[string]bool{}          // 已登记过的 URL
	var httpSources []string
	var extra []string // 由清单展开出来的订阅

	for _, src := range sources {
		if IsFileSource(src) {
			body, path, err := ReadLocalSource(src, 8<<20)
			if err != nil {
				stats.SourcesFailed++
				stats.Warnings = append(stats.Warnings, err.Error())
				continue
			}
			if list := ExtractSubscriptionList(body); len(list) > 0 {
				listSources[src] = true
				stats.Warnings = append(stats.Warnings, fmt.Sprintf("本地清单 %s：展开 %d 条订阅", filepath.Base(path), len(list)))
				for _, u := range list {
					if !seen[u] && len(httpSources) < 64 {
						seen[u] = true
						httpSources = append(httpSources, u)
						extra = append(extra, u)
					}
				}
				continue
			}
			inline[src] = body
			inlineLabel[src] = filepath.Base(path)
			continue
		}
		if fetch.IsHTTP(src) && !seen[src] {
			seen[src] = true
			httpSources = append(httpSources, src)
		}
	}

	// 2) 拉取 http(s)；返回内容若是一份「订阅清单」再展开一层（本地聚合器常见）
	results := s.Fetcher.FetchAll(ctx, httpSources)
	bodyByURL := make(map[string]fetch.Result, len(results))
	for _, r := range results {
		bodyByURL[r.URL] = r
	}
	var more []string
	for _, r := range results {
		if !r.OK() {
			continue
		}
		if list := ExtractSubscriptionList(r.Body); len(list) > 0 {
			listSources[r.URL] = true
			for _, u := range list {
				if !seen[u] && len(more) < 32 {
					seen[u] = true
					more = append(more, u)
					extra = append(extra, u)
				}
			}
		}
	}
	if len(more) > 0 {
		stats.Warnings = append(stats.Warnings, fmt.Sprintf("来源里含订阅清单，已展开 %d 条", len(more)))
		for _, r := range s.Fetcher.FetchAll(ctx, more) {
			bodyByURL[r.URL] = r
		}
	}

	// 3) 解析
	var all []model.Node
	for _, src := range sources {
		if body, ok := inline[src]; ok {
			pr := parse.ParseContent(body, inlineLabel[src])
			all = append(all, pr.Nodes...)
			stats.Warnings = append(stats.Warnings, pr.Warnings...)
			continue
		}
		if listSources[src] {
			continue
		}
		if fetch.IsHTTP(src) {
			r := bodyByURL[src]
			if !r.OK() {
				stats.SourcesFailed++
				stats.Warnings = append(stats.Warnings, fmt.Sprintf("%s 拉取失败：%v", r.Host, r.Err))
				continue
			}
			pr := parse.ParseContent(r.Body, r.Host)
			all = append(all, pr.Nodes...)
			stats.Warnings = append(stats.Warnings, pr.Warnings...)
			continue
		}
		n, err := parse.ParseURI(src)
		if err != nil {
			stats.SourcesFailed++
			stats.Warnings = append(stats.Warnings, "节点链接解析失败："+err.Error())
			continue
		}
		n.Source = "直链节点"
		all = append(all, *n)
	}

	// 展开出来的订阅同样参与合并
	for _, u := range extra {
		r := bodyByURL[u]
		if !r.OK() {
			stats.Warnings = append(stats.Warnings, fmt.Sprintf("清单里的 %s 拉取失败：%v", r.Host, r.Err))
			continue
		}
		pr := parse.ParseContent(r.Body, r.Host)
		all = append(all, pr.Nodes...)
		stats.Warnings = append(stats.Warnings, pr.Warnings...)
	}
	stats.Parsed = len(all)

	if len(all) == 0 {
		if stats.SourcesFailed == len(sources) {
			msg := "订阅拉取失败："
			if len(stats.Warnings) > 0 {
				msg += stats.Warnings[0]
			} else {
				msg += "所有来源均不可用"
			}
			return emit.Result{}, stats, upstream(msg)
		}
		return emit.Result{}, stats, noNodes("没有可用节点：请检查筛选条件，以及节点协议是否兼容所选客户端。")
	}

	// 3) 清洗
	renameRules, renameWarnings := clean.ParseRename(p.Rename)
	stats.Warnings = append(stats.Warnings, renameWarnings...)
	cleanOpt := clean.Options{
		Include:       clean.SplitFilters(p.Include),
		Exclude:       clean.SplitFilters(p.Exclude),
		Rename:        renameRules,
		Emoji:         p.Emoji,
		Sort:          p.Sort,
		Dedupe:        true,
		FilterInvalid: true,
		UniqueName:    true,
		AppendType:    p.AppendType,
	}
	nodes, cstats := clean.Apply(all, cleanOpt)
	stats.Clean = cstats
	if len(nodes) == 0 {
		return emit.Result{}, stats, noNodes("没有可用节点：请检查筛选条件，以及节点协议是否兼容所选客户端。")
	}

	// 4) 规则方案（仅完整配置格式需要）
	var plan *rules.Plan
	if isConfigTarget(p.Target) {
		built, st, err := s.buildPlan(ctx, p.Config)
		if err != nil {
			return emit.Result{}, stats, err
		}
		plan = built
		stats.RuleCacheStale = st.Stale
		stats.Warnings = append(stats.Warnings, st.Warnings...)
		stats.Warnings = append(stats.Warnings, st.Warnings...)

		// 测速地址：默认改成不依赖 Google 的 204 端点；healthcheck=google 可还原 ACL4SSR 原行为。
		applyHealthcheck(plan, ResolveHealthcheck(p.Healthcheck))
	}

	// 5) 渲染
	opt := emit.Options{
		Target:        p.Target,
		Emoji:         p.Emoji,
		UDP:           p.UDP,
		TFO:           p.TFO,
		Sort:          p.Sort,
		AppendType:    p.AppendType,
		SkipCertCheck: p.SCV,
		FilterInvalid: p.FDN,
		Expand:        p.Expand,
		List:          p.List,
		Insert:        p.Insert,
		NewName:       p.NewName,
		Filename:      p.Filename,
		Version:       p.Ver,
		ManagedURL:    managedURL(p, baseURL),
		RulesBaseURL:  baseURL,
		Groups:        isConfigTarget(p.Target),
		Healthcheck:   ResolveHealthcheck(p.Healthcheck),
		Hardening: emit.Hardening{
			DNS:         p.DNS,
			FakeIP:      p.FakeIP,
			NoIPv6:      p.NoIPv6,
			Sniff:       p.Sniff,
			NTPDirect:   p.NTP,
			Fingerprint: p.Fingerprint,
			AILock:      p.AILock,
		},
		ServiceConfig: policy.Config{
			Enabled:     splitList(p.Services),
			Egress:      p.Egress,
			Lock:        p.AILock,
			Healthcheck: ResolveHealthcheck(p.Healthcheck),
		},
	}
	res, err := emit.Render(p.Target, nodes, plan, opt)
	if err != nil {
		if err == emit.ErrNoNode {
			return emit.Result{}, stats, noNodes("没有可用节点：请检查筛选条件，以及节点协议是否兼容所选客户端。")
		}
		return emit.Result{}, stats, internal("配置生成失败：" + err.Error())
	}
	if len(res.Body) == 0 {
		return emit.Result{}, stats, internal("配置生成失败：结果为空。")
	}
	res.Warnings = append(res.Warnings, stats.Warnings...)
	stats.Warnings = res.Warnings
	stats.Final = len(nodes)
	return res, stats, nil
}

func isConfigTarget(target string) bool {
	switch strings.ToLower(strings.TrimSpace(target)) {
	case "clash", "clashr", "mihomo", "clash-verge", "stash",
		"singbox", "sing-box", "surge", "surge4", "surge5",
		"quanx", "quan", "quantumultx", "loon", "surfboard":
		return true
	}
	return false
}

func managedURL(p Params, baseURL string) string {
	if baseURL == "" {
		return ""
	}
	q := url.Values{}
	q.Set("target", p.Target)
	q.Set("url", strings.Join(SplitSources(p.URL), "|"))
	if p.Config != "" {
		q.Set("config", p.Config)
	}
	if v := strings.TrimSpace(p.Healthcheck); v != "" {
		q.Set("healthcheck", v)
	}
	for k, v := range map[string]bool{
		"emoji": p.Emoji, "udp": p.UDP, "tfo": p.TFO, "sort": p.Sort,
		"append_type": p.AppendType, "scv": p.SCV, "expand": p.Expand, "insert": p.Insert,
	} {
		if v {
			q.Set(k, "true")
		}
	}
	return strings.TrimRight(baseURL, "/") + "/sub?" + q.Encode()
}

// planStatus 描述方案装配状态。
type planStatus struct {
	Warnings []string
	Stale    bool
}

// buildPlan 把 config 引用解析为方案。
func (s *Server) buildPlan(ctx context.Context, ref string) (*rules.Plan, planStatus, error) {
	var content, name string

	switch {
	case ref == "":
		preset := rules.DefaultPreset()
		c, n, ok := rules.BuiltinINI(preset.Key)
		if !ok {
			return nil, planStatus{}, internal("内置方案缺失：" + preset.Key)
		}
		content, name = c, n
	case strings.HasPrefix(strings.ToLower(ref), "http://") || strings.HasPrefix(strings.ToLower(ref), "https://"):
		// 本站 /configs/<id>.ini 直接读存储，省一次自请求
		if id := configIDFromURL(ref); id != "" {
			if c, ok := s.Store.Config(id); ok {
				content, name = c, id+".ini"
				break
			}
		}
		res := s.Fetcher.FetchAll(ctx, []string{ref})
		if len(res) != 1 || !res[0].OK() {
			errMsg := "无法获取规则配置"
			if len(res) == 1 && res[0].Err != nil {
				errMsg = res[0].Err.Error()
			}
			return nil, planStatus{}, badRequest("规则配置拉取失败：" + errMsg)
		}
		content, name = string(res[0].Body), "remote.ini"
	default:
		if c, n, ok := rules.BuiltinINI(ref); ok {
			content, name = c, n
			break
		}
		if preset, ok := rules.ResolvePreset(ref); ok {
			if c, n, ok := rules.BuiltinINI(preset.Key); ok {
				content, name = c, n
				break
			}
		}
		return nil, planStatus{}, badRequest("请选择内置规则，或使用 http(s) 远程配置地址。")
	}

	ini, err := rules.ParseINI(content)
	if err != nil {
		return nil, planStatus{}, badRequest("规则配置格式不正确：" + err.Error())
	}
	builder := &rules.Builder{Loader: s.Loader}
	plan, err := builder.Build(ctx, ini)
	if err != nil {
		return nil, planStatus{}, internal("规则装配失败：" + err.Error())
	}
	st := planStatus{Warnings: plan.Warnings, Stale: plan.Stale}
	plan.Origin = name
	return plan, st, nil
}

// configIDFromURL 从 /configs/<id>.ini 提取 id。
func configIDFromURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	p := strings.TrimPrefix(u.Path, "/")
	if !strings.HasPrefix(p, "configs/") {
		return ""
	}
	p = strings.TrimPrefix(p, "configs/")
	p = strings.TrimSuffix(p, ".ini")
	if !isSimpleID(p) {
		return ""
	}
	return p
}

func isSimpleID(s string) bool {
	if len(s) < 6 || len(s) > 64 {
		return false
	}
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// ---- JSON body → url.Values ----

// bodyToValues 把任意 JSON 对象转成 url.Values（bool/number/string 都接受）。
func bodyToValues(body []byte) (url.Values, error) {
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		return nil, err
	}
	q := url.Values{}
	for k, v := range raw {
		switch t := v.(type) {
		case string:
			q.Set(k, t)
		case bool:
			q.Set(k, strconv.FormatBool(t))
		case float64:
			q.Set(k, strconv.FormatFloat(t, 'f', -1, 64))
		case nil:
			// 忽略
		default:
			b, _ := json.Marshal(t)
			q.Set(k, string(b))
		}
	}
	return q, nil
}

// splitList 把逗号/分号/空白分隔的列表拆开。
func splitList(s string) []string {
	if strings.TrimSpace(s) == "" {
		return nil
	}
	fields := strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}
