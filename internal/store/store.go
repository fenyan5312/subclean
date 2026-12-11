// Package store 提供短链与上传配置的持久化（单进程、文件存储、原子写）。
package store

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// ConfigMeta 记录上传配置的元信息。
type ConfigMeta struct {
	CreatedAt time.Time `json:"created_at"`
	Size      int       `json:"size"`
}

type state struct {
	ShortLinks map[string]string    `json:"short_links"`
	Configs    map[string]ConfigMeta `json:"configs"`
}

// Store 是文件型键值存储。
type Store struct {
	dir string

	mu    sync.RWMutex
	state state
}

// New 打开（或初始化）数据目录。
func New(dir string) (*Store, error) {
	if dir == "" {
		dir = "data"
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	s := &Store{dir: dir}
	s.state = state{ShortLinks: map[string]string{}, Configs: map[string]ConfigMeta{}}
	raw, err := os.ReadFile(s.statePath())
	if err == nil {
		var st state
		if json.Unmarshal(raw, &st) == nil {
			if st.ShortLinks != nil {
				s.state.ShortLinks = st.ShortLinks
			}
			if st.Configs != nil {
				s.state.Configs = st.Configs
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	return s, nil
}

func (s *Store) statePath() string  { return filepath.Join(s.dir, "state.json") }
func (s *Store) configPath(id string) string {
	return filepath.Join(s.dir, "configs", id+".ini")
}

// NewID 生成 16 字节随机 id（base64url，22 字符）。
func NewID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		// 退化：时间戳 + 进程内计数
		return strings.NewReplacer("+", "-", "/", "_", "=", "").Replace(
			base64.StdEncoding.EncodeToString([]byte(time.Now().Format(time.RFC3339Nano))))
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// SaveShort 保存短链映射。
func (s *Store) SaveShort(id, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.ShortLinks[id] = target
	return s.flushLocked()
}

// Short 查询短链。
func (s *Store) Short(id string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.state.ShortLinks[id]
	return v, ok
}

// Counts 返回短链与配置数量。
func (s *Store) Counts() (int, int) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.state.ShortLinks), len(s.state.Configs)
}

// SaveConfig 保存上传的 INI 内容。
func (s *Store) SaveConfig(id, content string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	dir := filepath.Join(s.dir, "configs")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	p := s.configPath(id)
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(content), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, p); err != nil {
		return err
	}
	s.state.Configs[id] = ConfigMeta{CreatedAt: time.Now(), Size: len(content)}
	return s.flushLocked()
}

// Config 读取上传的 INI。
func (s *Store) Config(id string) (string, bool) {
	s.mu.RLock()
	_, ok := s.state.Configs[id]
	s.mu.RUnlock()
	if !ok {
		// 允许进程外写入的文件
		if b, err := os.ReadFile(s.configPath(id)); err == nil {
			return string(b), true
		}
		return "", false
	}
	b, err := os.ReadFile(s.configPath(id))
	if err != nil {
		return "", false
	}
	return string(b), true
}

func (s *Store) flushLocked() error {
	raw, err := json.MarshalIndent(s.state, "", "  ")
	if err != nil {
		return err
	}
	p := s.statePath()
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// ValidID 校验 id 形态，避免路径穿越。
func ValidID(id string) bool {
	if len(id) < 6 || len(id) > 64 {
		return false
	}
	for _, r := range id {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}
