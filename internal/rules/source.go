package rules

import (
	"context"
	"crypto/sha1"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"subclean/internal/fetch"
)

// Loaded 是一个规则集加载结果。
type Loaded struct {
	Text   string
	Origin string // embed | net | cache
	Stale  bool
}

type memEntry struct {
	text string
	at   time.Time
	// 解析后的规则缓存，避免重复解析大列表
	rules []Rule
}

// Loader 负责把 ruleset 来源解析成规则文本/规则列表，并维护缓存。
type Loader struct {
	Fetcher  *fetch.Fetcher
	CacheDir string
	TTL      time.Duration

	mu  sync.Mutex
	mem map[string]*memEntry
}

// NewLoader 创建加载器。cacheDir 为空时禁用磁盘缓存。
func NewLoader(cacheDir string, f *fetch.Fetcher) *Loader {
	if f == nil {
		f = fetch.New()
	}
	return &Loader{
		Fetcher:  f,
		CacheDir: cacheDir,
		TTL:      24 * time.Hour,
		mem:      make(map[string]*memEntry),
	}
}

func cacheKey(src string) string {
	sum := sha1.Sum([]byte(src))
	return hex.EncodeToString(sum[:])
}

// Load 解析一个 ruleset 来源。
func (l *Loader) Load(ctx context.Context, src string) (Loaded, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return Loaded{}, errors.New("规则集来源为空")
	}

	// 相对路径 → 内置
	if !fetch.IsHTTP(src) && !strings.HasPrefix(src, "[]") {
		if text, ok := builtinList(src); ok {
			return Loaded{Text: text, Origin: "embed"}, nil
		}
		return Loaded{}, fmt.Errorf("找不到内置规则集：%s", src)
	}

	if !fetch.IsHTTP(src) {
		return Loaded{}, fmt.Errorf("无法识别的规则集来源：%s", src)
	}

	// 内存缓存
	l.mu.Lock()
	if e, ok := l.mem[src]; ok && time.Since(e.at) < l.TTL {
		l.mu.Unlock()
		return Loaded{Text: e.text, Origin: "cache"}, nil
	}
	l.mu.Unlock()

	// 磁盘缓存（未过期）
	if text, fresh, ok := l.readDisk(src); ok && fresh {
		l.store(src, text)
		return Loaded{Text: text, Origin: "cache"}, nil
	}

	// 网络拉取
	timeoutCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	res := l.Fetcher.FetchAll(timeoutCtx, []string{src})
	if len(res) == 1 && res[0].OK() {
		text := string(res[0].Body)
		l.writeDisk(src, text)
		l.store(src, text)
		return Loaded{Text: text, Origin: "net"}, nil
	}

	// 过期磁盘缓存兜底
	if text, _, ok := l.readDisk(src); ok {
		l.store(src, text)
		return Loaded{Text: text, Origin: "cache", Stale: true}, nil
	}

	// 内置快照兜底（ACL4SSR 远程 URL ↔ 内置同名文件）
	if text, ok := listByURL(src); ok {
		l.store(src, text)
		return Loaded{Text: text, Origin: "embed", Stale: true}, nil
	}

	if len(res) == 1 {
		return Loaded{}, fmt.Errorf("规则集拉取失败：%s（%v）", fetch.HostOf(src), res[0].Err)
	}
	return Loaded{}, fmt.Errorf("规则集拉取失败：%s", fetch.HostOf(src))
}

func (l *Loader) store(src, text string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.mem[src] = &memEntry{text: text, at: time.Now()}
}

func (l *Loader) diskPath(src string) string {
	if l.CacheDir == "" {
		return ""
	}
	return filepath.Join(l.CacheDir, cacheKey(src)+".list")
}

func (l *Loader) readDisk(src string) (string, bool, bool) {
	p := l.diskPath(src)
	if p == "" {
		return "", false, false
	}
	st, err := os.Stat(p)
	if err != nil {
		return "", false, false
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return "", false, false
	}
	return string(b), time.Since(st.ModTime()) < l.TTL, true
}

func (l *Loader) writeDisk(src, text string) {
	p := l.diskPath(src)
	if p == "" {
		return
	}
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return
	}
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(text), 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, p)
}

// ParsedRules 返回解析后的规则（带内存缓存）。
func (l *Loader) ParsedRules(ctx context.Context, src string) ([]Rule, Loaded, error) {
	l.mu.Lock()
	if e, ok := l.mem[src]; ok && time.Since(e.at) < l.TTL && e.rules != nil {
		rules := e.rules
		l.mu.Unlock()
		return rules, Loaded{Text: e.text, Origin: "cache"}, nil
	}
	l.mu.Unlock()

	loaded, err := l.Load(ctx, src)
	if err != nil {
		return nil, Loaded{}, err
	}
	rules := ParseRuleList(loaded.Text)
	l.mu.Lock()
	l.mem[src] = &memEntry{text: loaded.Text, at: time.Now(), rules: rules}
	l.mu.Unlock()
	return rules, loaded, nil
}
