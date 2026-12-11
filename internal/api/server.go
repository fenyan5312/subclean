// Package api 提供 HTTP 接口：健康检查、订阅转换、短链、配置上传、规则源。
package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"

	"subclean/internal/emit"
	"subclean/internal/fetch"
	"subclean/internal/rules"
	"subclean/internal/store"
	"subclean/web"
)

const maxBodyBytes = 1 << 20

// Server 聚合所有依赖。
type Server struct {
	Version string
	Fetcher *fetch.Fetcher
	Loader  *rules.Loader
	Store   *store.Store
	Logger  *log.Logger
}

// New 创建服务器。
func New(version, dataDir string) (*Server, error) {
	st, err := store.New(dataDir)
	if err != nil {
		return nil, err
	}
	f := fetch.New()
	return &Server{
		Version: version,
		Fetcher: f,
		Loader:  rules.NewLoader(cacheDir(dataDir), f),
		Store:   st,
		Logger:  log.Default(),
	}, nil
}

func cacheDir(dataDir string) string {
	if dataDir == "" {
		return "data/cache/rules"
	}
	return dataDir + "/cache/rules"
}

// Handler 返回完整路由。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/presets", s.handlePresets)
	mux.HandleFunc("GET /api/targets", s.handleTargets)
	mux.HandleFunc("POST /api/convert", s.handleConvertJSON)
	mux.HandleFunc("GET /sub", s.handleConvertQuery)
	mux.HandleFunc("POST /api/shorten", s.handleShorten)
	mux.HandleFunc("GET /s/", s.handleShortRedirect)
	mux.HandleFunc("POST /api/config", s.handleConfigUpload)
	mux.HandleFunc("GET /configs/", s.handleConfigGet)
	mux.HandleFunc("GET /rules/source", s.handleRuleSource)
	mux.HandleFunc("GET /api/services", s.handleServices)
	mux.HandleFunc("POST /api/reach", s.handleReach)
	mux.HandleFunc("GET /api/doctor", s.handleDoctor)
	mux.HandleFunc("POST /api/doctor", s.handleDoctor)
	mux.HandleFunc("GET /", s.handleStatic)
	return s.middleware(mux)
}

// ---------- 中间件 ----------

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int
}

func (r *statusRecorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = 200
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += n
	return n, err
}

func (s *Server) middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}

		// CORS：允许自建前端跨域调用
		rec.Header().Set("Access-Control-Allow-Origin", "*")
		rec.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		rec.Header().Set("Access-Control-Allow-Headers", "content-type")
		rec.Header().Set("Access-Control-Expose-Headers", "x-subclean-stats, x-subclean-warnings, x-subclean-rule-cache, content-disposition")
		if r.Method == http.MethodOptions {
			rec.WriteHeader(http.StatusNoContent)
			return
		}

		defer func() {
			if v := recover(); v != nil {
				s.Logger.Printf("panic path=%s err=%v", r.URL.Path, v)
				writeError(rec, internal("服务内部错误，请查看服务端日志。"))
			}
			status := rec.status
			if status == 0 {
				status = 200
			}
			s.Logger.Printf("ts=%s method=%s path=%s status=%d bytes=%d ms=%d",
				start.Format(time.RFC3339), r.Method, r.URL.Path, status, rec.bytes, time.Since(start).Milliseconds())
		}()

		next.ServeHTTP(rec, r)
	})
}

// ---------- 响应助手 ----------

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	if ae, ok := err.(*APIError); ok {
		writeJSON(w, ae.Status, map[string]string{"error": ae.Message})
		return
	}
	writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
}

func baseURLOf(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	if proto := r.Header.Get("X-Forwarded-Proto"); proto != "" {
		scheme = strings.Split(proto, ",")[0]
	}
	host := r.Host
	if fwd := r.Header.Get("X-Forwarded-Host"); fwd != "" {
		host = strings.Split(fwd, ",")[0]
	}
	return scheme + "://" + host
}

// ---------- handlers ----------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	shortLinks, configs := s.Store.Counts()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok": true,
		"engine": map[string]any{
			"ok":      true,
			"version": s.Version,
		},
		"presets":    len(rules.Presets()),
		"targets":    len(emit.Targets),
		"shortlinks": shortLinks,
		"configs":    configs,
	})
}

func (s *Server) handlePresets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"presets": rules.Presets()})
}

func (s *Server) handleTargets(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"targets": emit.Targets})
}

func (s *Server) handleConvertJSON(w http.ResponseWriter, r *http.Request) {
	body, err := readLimited(r)
	if err != nil {
		writeError(w, badRequest(err.Error()))
		return
	}
	q, err := bodyToValues(body)
	if err != nil {
		writeError(w, badRequest("请求体不是合法 JSON 对象。"))
		return
	}
	s.convert(w, r, q)
}

func (s *Server) handleConvertQuery(w http.ResponseWriter, r *http.Request) {
	s.convert(w, r, r.URL.Query())
}

func (s *Server) convert(w http.ResponseWriter, r *http.Request, q url.Values) {
	p := ParseParams(q)
	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	res, stats, err := s.Convert(ctx, p, baseURLOf(r))
	if err != nil {
		writeError(w, err)
		return
	}

	w.Header().Set("Content-Type", res.ContentType)
	w.Header().Set("Cache-Control", "no-store")
	if stats.RuleCacheStale {
		w.Header().Set("x-subclean-rule-cache", "stale")
	}
	if raw, err := json.Marshal(stats); err == nil {
		w.Header().Set("x-subclean-stats", string(raw))
	}
	if len(stats.Warnings) > 0 {
		if raw, err := json.Marshal(stats.Warnings); err == nil {
			w.Header().Set("x-subclean-warnings", base64.RawURLEncoding.EncodeToString(raw))
		}
	}
	if p.Filename != "" {
		name := strings.TrimSuffix(p.Filename, path.Ext(p.Filename)) + res.Ext
		w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"")
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(res.Body)
}

func sanitizeFilename(s string) string {
	replacer := strings.NewReplacer("\"", "", "\r", "", "\n", "", "\\", "_", "/", "_")
	return replacer.Replace(s)
}

func readLimited(r *http.Request) ([]byte, error) {
	r.Body = http.MaxBytesReader(nil, r.Body, maxBodyBytes)
	defer r.Body.Close()
	buf := make([]byte, 0, 4096)
	tmp := make([]byte, 32*1024)
	for {
		n, err := r.Body.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) > maxBodyBytes {
				return nil, fmt.Errorf("请求体超过 1 MB")
			}
		}
		if err != nil {
			if err.Error() == "EOF" {
				break
			}
			if strings.Contains(err.Error(), "http: request body too large") {
				return nil, fmt.Errorf("请求体超过 1 MB")
			}
			break
		}
	}
	return buf, nil
}

// handleRuleSource 输出 sing-box source 格式的规则集（供 route.rule_set 远程引用）。
func (s *Server) handleRuleSource(w http.ResponseWriter, r *http.Request) {
	src := strings.TrimSpace(r.URL.Query().Get("src"))
	if src == "" {
		writeError(w, badRequest("缺少 src 参数。"))
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	loaded, err := s.Loader.Load(ctx, src)
	if err != nil {
		writeError(w, upstream(err.Error()))
		return
	}
	list := rules.ParseRuleList(loaded.Text)

	buckets := map[string][]string{}
	order := make([]string, 0, 6)
	add := func(key, v string) {
		if _, ok := buckets[key]; !ok {
			order = append(order, key)
		}
		buckets[key] = append(buckets[key], v)
	}
	for _, rule := range list {
		switch rule.Type {
		case "DOMAIN":
			add("domain", rule.Payload)
		case "DOMAIN-SUFFIX":
			add("domain_suffix", rule.Payload)
		case "DOMAIN-KEYWORD":
			add("domain_keyword", rule.Payload)
		case "DOMAIN-REGEX":
			add("domain_regex", rule.Payload)
		case "IP-CIDR", "IP-CIDR6":
			add("ip_cidr", rule.Payload)
		case "SRC-IP-CIDR":
			add("source_ip_cidr", rule.Payload)
		case "PROCESS-NAME":
			add("process_name", rule.Payload)
		}
	}
	out := map[string]any{"version": 1}
	items := make([]any, 0, len(order))
	for _, key := range order {
		items = append(items, map[string]any{key: buckets[key]})
	}
	out["rules"] = items

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	if loaded.Stale {
		w.Header().Set("x-subclean-rule-cache", "stale")
	}
	w.Header().Set("Cache-Control", "public, max-age=3600")
	_ = json.NewEncoder(w).Encode(out)
}

// ---------- 静态资源 ----------

func (s *Server) handleStatic(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if p == "" || p == "." {
		p = "index.html"
	}
	switch p {
	case "index.html", "app.js", "style.css", "theme-init.js", "favicon.svg":
	default:
		// 未知路径回落到 SPA 首页
		p = "index.html"
	}
	data, err := web.FS.ReadFile(p)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", contentTypeOf(p))
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func contentTypeOf(p string) string {
	switch {
	case strings.HasSuffix(p, ".html"):
		return "text/html; charset=utf-8"
	case strings.HasSuffix(p, ".js"):
		return "text/javascript; charset=utf-8"
	case strings.HasSuffix(p, ".css"):
		return "text/css; charset=utf-8"
	case strings.HasSuffix(p, ".svg"):
		return "image/svg+xml"
	}
	return "application/octet-stream"
}

var _ = strconv.Itoa
