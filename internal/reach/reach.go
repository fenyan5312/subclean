// Package reach 做「本机（内网）→ 平台」的可达性探测。
//
// 支持直连、HTTP(S) 代理、SOCKS5 代理；SOCKS5 把域名交给代理解析，避免本地 DNS 泄露。
package reach

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"subclean/internal/policy"
)

var timeZero = time.Time{}

// Target 是一个待探测目标。
type Target struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	URL  string `json:"url"`
}

// Result 是单个目标的探测结果。
type Result struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	URL    string `json:"url"`
	OK     bool   `json:"ok"`
	Status int    `json:"status"`
	MS     int64  `json:"ms"`
	Error  string `json:"error,omitempty"`
}

// Options 控制探测行为。
type Options struct {
	Proxy       string
	Targets     []Target
	Timeout     time.Duration
	Concurrency int
}

// Probes 是各服务的官方入口（只用于连通性判断，不携带任何凭据）。
var Probes = map[string]string{
	"claude":     "https://claude.ai",
	"chatgpt":    "https://chatgpt.com",
	"gemini":     "https://gemini.google.com",
	"perplexity": "https://www.perplexity.ai",
	"copilot":    "https://githubcopilot.com",

	"tiktok":    "https://www.tiktok.com",
	"instagram": "https://www.instagram.com",
	"x":         "https://x.com",
	"facebook":  "https://www.facebook.com",
	"reddit":    "https://www.reddit.com",
	"telegram":  "https://telegram.org",
	"whatsapp":  "https://www.whatsapp.com",

	"amazon":     "https://www.amazon.com",
	"ebay":       "https://www.ebay.com",
	"aliexpress": "https://www.aliexpress.com",
	"temu":       "https://www.temu.com",
	"ozon":       "https://www.ozon.ru",
	"shopee":     "https://shopee.sg",
	"tiktokshop": "https://shop.tiktok.com",
	"shopify":    "https://www.shopify.com",
	"paypal":     "https://www.paypal.com",
}

// TargetsFor 按服务 id 生成探测目标（保持输入顺序）。
func TargetsFor(ids []string) ([]Target, []string) {
	var out []Target
	var missing []string
	for _, id := range ids {
		id = strings.ToLower(strings.TrimSpace(id))
		if id == "" {
			continue
		}
		u, ok := Probes[id]
		if !ok {
			missing = append(missing, id)
			continue
		}
		name := id
		if svc, ok := policy.ByID(id); ok {
			name = svc.Name
		}
		out = append(out, Target{ID: id, Name: name, URL: u})
	}
	return out, missing
}

// AllTargets 返回全部可探测服务。
func AllTargets() []Target {
	ids := make([]string, 0, len(policy.Services))
	for _, svc := range policy.Services {
		if _, ok := Probes[svc.ID]; ok {
			ids = append(ids, svc.ID)
		}
	}
	out, _ := TargetsFor(ids)
	return out
}

// Run 并发探测所有目标。
func Run(ctx context.Context, opt Options) ([]Result, error) {
	if len(opt.Targets) == 0 {
		return nil, fmt.Errorf("没有待探测的目标")
	}
	timeout := opt.Timeout
	if timeout <= 0 {
		timeout = 8 * time.Second
	}
	tr, err := transportFor(opt.Proxy, timeout)
	if err != nil {
		return nil, err
	}
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	results := make([]Result, len(opt.Targets))
	conc := opt.Concurrency
	if conc <= 0 {
		conc = 6
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, t := range opt.Targets {
		wg.Add(1)
		go func(i int, t Target) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = probe(ctx, client, t, timeout)
		}(i, t)
	}
	wg.Wait()
	return results, nil
}

func probe(ctx context.Context, client *http.Client, t Target, timeout time.Duration) Result {
	res := Result{ID: t.ID, Name: t.Name, URL: t.URL}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, t.URL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36")
	req.Header.Set("Accept", "text/html,application/xhtml+xml")
	req.Header.Set("Cache-Control", "no-cache")

	start := time.Now()
	resp, err := client.Do(req)
	res.MS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = simplify(err)
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 32<<10))
	res.Status = resp.StatusCode
	res.OK = true
	return res
}

func simplify(err error) string {
	msg := err.Error()
	switch {
	case strings.Contains(msg, "context deadline exceeded"), strings.Contains(msg, "Timeout"):
		return "超时"
	case strings.Contains(msg, "no such host"):
		return "域名解析失败"
	case strings.Contains(msg, "connection refused"):
		return "连接被拒绝"
	case strings.Contains(msg, "certificate"):
		return "TLS 证书错误"
	case strings.Contains(msg, "SOCKS5"):
		return msg
	case strings.Contains(msg, "proxyconnect"):
		return "代理连接失败"
	}
	if len(msg) > 160 {
		msg = msg[:160] + "…"
	}
	return msg
}

// transportFor 根据代理地址构造 Transport。
func transportFor(raw string, timeout time.Duration) (*http.Transport, error) {
	base := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: timeout,
		IdleConnTimeout:     30 * time.Second,
		MaxIdleConnsPerHost: 2,
	}
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return base, nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("代理地址格式不正确，示例：http://127.0.0.1:7890 或 socks5://127.0.0.1:7891")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		base.Proxy = http.ProxyURL(u)
		return base, nil
	case "socks5", "socks5h", "socks":
		addr := u.Host
		if u.Port() == "" {
			addr = net.JoinHostPort(u.Hostname(), "1080")
		}
		d := &socks5Dialer{addr: addr}
		if u.User != nil {
			d.user = u.User.Username()
			d.pass, _ = u.User.Password()
		}
		base.Proxy = nil
		base.DialContext = d.dialContext
		return base, nil
	}
	return nil, fmt.Errorf("不支持的代理协议：%s", u.Scheme)
}
