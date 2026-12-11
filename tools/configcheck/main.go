// Command configcheck 校验生成的配置是否可被对应客户端解析。
//
// 用法：
//
//	subclean … | go run ./tools/configcheck -kind clash
//	go run ./tools/configcheck -kind singbox -f config.json
//
// 退出码 0 表示通过，1 表示不通过（stderr 打印原因）。
package main

import (
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"gopkg.in/yaml.v3"
)

func main() {
	kind := flag.String("kind", "", "clash|singbox|plain|surge|quanx|loon")
	file := flag.String("f", "", "输入文件（默认 stdin）")
	expectNodes := flag.Int("nodes", -1, "期望的节点数（-1 不检查）")
	flag.Parse()

	var data []byte
	var err error
	if *file != "" {
		data, err = os.ReadFile(*file)
	} else {
		data, err = io.ReadAll(os.Stdin)
	}
	if err != nil {
		fail("读取输入失败: %v", err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		fail("输入为空")
	}

	switch strings.ToLower(*kind) {
	case "clash":
		checkClash(data, *expectNodes)
	case "singbox":
		checkSingbox(data, *expectNodes)
	case "plain":
		checkPlain(data, *expectNodes)
	case "surge", "quanx", "loon", "surfboard":
		checkINI(data)
	default:
		fail("未知 kind: %q", *kind)
	}
	fmt.Println("OK")
}

func checkClash(data []byte, want int) {
	var doc struct {
		Proxies     []map[string]any `yaml:"proxies"`
		ProxyGroups []map[string]any `yaml:"proxy-groups"`
		Rules       []string         `yaml:"rules"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		fail("YAML 解析失败: %v", err)
	}
	if len(doc.Proxies) == 0 {
		fail("proxies 为空")
	}
	if want >= 0 && len(doc.Proxies) != want {
		fail("proxies=%d，期望 %d", len(doc.Proxies), want)
	}
	names := map[string]bool{}
	for _, p := range doc.Proxies {
		n, _ := p["name"].(string)
		if n == "" {
			fail("存在无名节点")
		}
		if names[n] {
			fail("节点名重复: %s", n)
		}
		names[n] = true
		if _, ok := p["type"]; !ok {
			fail("节点 %s 缺少 type", n)
		}
	}
	for _, g := range doc.ProxyGroups {
		if _, ok := g["proxies"]; !ok {
			fail("代理组 %v 缺少 proxies", g["name"])
		}
	}
	if len(doc.Rules) == 0 {
		fail("rules 为空")
	}
	last := doc.Rules[len(doc.Rules)-1]
	if !strings.HasPrefix(last, "MATCH,") && !strings.HasPrefix(last, "FINAL,") {
		fail("最后一条规则不是兜底规则: %q", last)
	}
	fmt.Printf("clash: %d nodes, %d groups, %d rules\n", len(doc.Proxies), len(doc.ProxyGroups), len(doc.Rules))
}

func checkSingbox(data []byte, want int) {
	var cfg struct {
		Outbounds []map[string]any `json:"outbounds"`
		Route     map[string]any   `json:"route"`
		Inbounds  []map[string]any `json:"inbounds"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		fail("JSON 解析失败: %v", err)
	}
	if len(cfg.Inbounds) == 0 {
		fail("inbounds 为空")
	}
	if len(cfg.Outbounds) == 0 {
		fail("outbounds 为空")
	}
	tags := map[string]bool{}
	proxies := 0
	for _, o := range cfg.Outbounds {
		tag, _ := o["tag"].(string)
		if tag != "" {
			if tags[tag] {
				fail("outbound tag 重复: %s", tag)
			}
			tags[tag] = true
		}
		switch o["type"] {
		case "selector", "urltest", "direct", "block", "dns":
		default:
			proxies++
		}
	}
	if want >= 0 && proxies != want {
		fail("代理 outbound=%d，期望 %d", proxies, want)
	}
	if cfg.Route == nil {
		fail("route 缺失")
	}
	if _, ok := cfg.Route["final"].(string); !ok {
		fail("route.final 缺失")
	}
	if _, ok := cfg.Route["rules"].([]any); !ok {
		fail("route.rules 缺失")
	}
	fmt.Printf("singbox: %d outbounds (%d proxies), final=%v\n", len(cfg.Outbounds), proxies, cfg.Route["final"])
}

func checkPlain(data []byte, want int) {
	text := strings.TrimSpace(string(data))
	if !strings.Contains(text, "://") {
		decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(text))
		if err != nil {
			decoded, err = base64.RawURLEncoding.DecodeString(strings.TrimSpace(text))
			if err != nil {
				fail("既不是节点明文也不是合法 base64: %v", err)
			}
		}
		text = strings.TrimSpace(string(decoded))
	}
	lines := strings.Split(text, "\n")
	n := 0
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if !strings.Contains(l, "://") {
			fail("存在非法节点行: %.60s", l)
		}
		n++
	}
	if want >= 0 && n != want {
		fail("节点行=%d，期望 %d", n, want)
	}
	fmt.Printf("plain: %d nodes\n", n)
}

func checkINI(data []byte) {
	s := string(data)
	if !strings.Contains(s, "[Proxy]") && !strings.Contains(s, "[server_local]") && !strings.Contains(s, "[filter_local]") {
		fail("缺少代理或规则段")
	}
	fmt.Printf("ini: %d bytes\n", len(data))
}

func fail(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}
