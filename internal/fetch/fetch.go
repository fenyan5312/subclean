// Package fetch 负责并发拉取订阅与规则源。
package fetch

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultUA 常见机场按 UA 返回不同格式，这里给一个主流 Clash 客户端标识。
const DefaultUA = "clash-verge/v2.3.1"

// Result 是单个源的拉取结果。
type Result struct {
	URL  string
	Host string
	Body []byte
	Err  error
}

// OK 判断是否成功。
func (r Result) OK() bool { return r.Err == nil }

// ErrAllFailed 表示所有源都失败。
var ErrAllFailed = errors.New("所有来源拉取失败")

// Fetcher 是带并发与限额的 HTTP 拉取器。
type Fetcher struct {
	Client      *http.Client
	Concurrency int
	MaxBody     int64
	UA          string
}

// New 创建默认配置的 Fetcher。
func New() *Fetcher {
	return &Fetcher{
		Client: &http.Client{
			Timeout: 20 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("重定向次数过多")
				}
				return nil
			},
		},
		Concurrency: 8,
		MaxBody:     8 << 20,
		UA:          DefaultUA,
	}
}

// HostOf 返回脱敏后的来源标识（协议+主机，不含路径与 token）。
func HostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "直链节点"
	}
	return u.Scheme + "://" + u.Host
}

// IsHTTP 判断一个来源是否是需要拉取的订阅地址。
func IsHTTP(raw string) bool {
	l := strings.ToLower(raw)
	return strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://")
}

// FetchAll 并发拉取所有 http(s) 来源，保持输入顺序返回。
func (f *Fetcher) FetchAll(ctx context.Context, urls []string) []Result {
	results := make([]Result, len(urls))
	if len(urls) == 0 {
		return results
	}
	conc := f.Concurrency
	if conc < 1 {
		conc = 1
	}
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup
	for i, u := range urls {
		wg.Add(1)
		go func(i int, u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[i] = f.fetchOne(ctx, u)
		}(i, u)
	}
	wg.Wait()
	return results
}

func (f *Fetcher) fetchOne(ctx context.Context, raw string) Result {
	res := Result{URL: raw, Host: HostOf(raw)}
	if !IsHTTP(raw) {
		res.Err = errors.New("不是 http(s) 地址")
		return res
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		res.Err = err
		return res
	}
	req.Header.Set("User-Agent", f.UA)
	req.Header.Set("Accept", "*/*")

	resp, err := f.Client.Do(req)
	if err != nil {
		res.Err = simplifyErr(err)
		return res
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		res.Err = fmt.Errorf("HTTP %d", resp.StatusCode)
		return res
	}
	limit := f.MaxBody
	if limit <= 0 {
		limit = 8 << 20
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		res.Err = err
		return res
	}
	if int64(len(body)) > limit {
		res.Err = fmt.Errorf("内容超过 %d MB 上限", limit>>20)
		return res
	}
	res.Body = body
	return res
}

func simplifyErr(err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	switch {
	case strings.Contains(msg, "timeout"), strings.Contains(msg, "deadline exceeded"):
		return errors.New("连接超时")
	case strings.Contains(msg, "no such host"):
		return errors.New("域名解析失败")
	case strings.Contains(msg, "connection refused"):
		return errors.New("连接被拒绝")
	case strings.Contains(msg, "certificate"):
		return errors.New("TLS 证书错误")
	}
	if len(msg) > 160 {
		msg = msg[:160] + "…"
	}
	return errors.New(msg)
}
