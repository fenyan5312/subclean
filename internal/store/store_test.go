package store

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func TestShortLinkPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	id := NewID()
	if !ValidID(id) {
		t.Fatalf("生成的 id 不合法: %q", id)
	}
	target := "https://example.com/sub?target=clash&url=x"
	if err := s.SaveShort(id, target); err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Short(id); !ok || got != target {
		t.Fatalf("读取失败: %q %v", got, ok)
	}

	// 重启后仍在
	s2, err := New(dir)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s2.Short(id); !ok || got != target {
		t.Fatalf("重启后丢失: %q %v", got, ok)
	}
	if _, err := os.Stat(filepath.Join(dir, "state.json")); err != nil {
		t.Fatalf("state.json 未落盘: %v", err)
	}
}

func TestConfigPersistence(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	id := NewID()
	content := "[custom]\nruleset=DIRECT,[]GEOIP,CN\n"
	if err := s.SaveConfig(id, content); err != nil {
		t.Fatal(err)
	}
	got, ok := s.Config(id)
	if !ok || got != content {
		t.Fatalf("读取失败: %q %v", got, ok)
	}
	s2, _ := New(dir)
	if got, ok := s2.Config(id); !ok || got != content {
		t.Fatalf("重启后丢失: %q %v", got, ok)
	}
	if _, ok := s.Config("nonexistent-id"); ok {
		t.Fatal("不存在的配置不应命中")
	}
}

func TestConcurrentWrites(t *testing.T) {
	dir := t.TempDir()
	s, _ := New(dir)
	var wg sync.WaitGroup
	ids := make([]string, 50)
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := NewID()
			ids[i] = id
			if err := s.SaveShort(id, "https://example.com/"+id); err != nil {
				t.Errorf("并发写失败: %v", err)
			}
		}(i)
	}
	wg.Wait()
	// 重新加载确认文件未损坏
	s2, err := New(dir)
	if err != nil {
		t.Fatalf("state.json 损坏: %v", err)
	}
	ok := 0
	for _, id := range ids {
		if _, found := s2.Short(id); found {
			ok++
		}
	}
	if ok != 50 {
		t.Fatalf("并发写入丢失: %d/50", ok)
	}
}

func TestValidID(t *testing.T) {
	for _, bad := range []string{"", "abc", "../../etc/passwd", "a/b", "id with space", "中文id"} {
		if ValidID(bad) {
			t.Errorf("应判为非法: %q", bad)
		}
	}
	if !ValidID("AbC-_123456") {
		t.Error("合法 id 被拒")
	}
}
