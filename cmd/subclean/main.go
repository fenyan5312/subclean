// Command subclean 是订阅清洗台的入口：单二进制，内嵌控制台与规则数据。
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"subclean/internal/api"
	"subclean/internal/doctor"
)

var version = "Xiao9clean v1.1.1"

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		os.Exit(runDoctor(os.Args[2:]))
	}
	addr := flag.String("addr", envOr("SUBCLEAN_ADDR", ":8080"), "监听地址，例如 :8080 或 127.0.0.1:8080")
	dataDir := flag.String("data", envOr("SUBCLEAN_DATA", "data"), "数据目录（短链、上传配置、规则缓存）")
	showVersion := flag.Bool("version", false, "打印版本并退出")
	flag.Parse()

	if *showVersion {
		fmt.Printf("%s (%s/%s, go %s)\n", version, runtime.GOOS, runtime.GOARCH, runtime.Version())
		return
	}

	log.SetFlags(log.LstdFlags)
	srv, err := api.New(version, *dataDir)
	if err != nil {
		log.Fatalf("初始化失败: %v", err)
	}

	httpServer := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		log.Printf("订阅清洗台 %s 已启动 → http://%s", version, displayAddr(*addr))
		if err := httpServer.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			log.Fatalf("服务启动失败: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop

	log.Println("正在关闭…")
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		log.Printf("关闭异常: %v", err)
	}
}

func displayAddr(addr string) string {
	if len(addr) > 0 && addr[0] == ':' {
		return "127.0.0.1" + addr
	}
	return addr
}

// runDoctor 执行环境自检子命令。
func runDoctor(args []string) int {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	configPath := fs.String("config", "", "配置文件路径（Clash YAML / sing-box JSON）")
	configURL := fs.String("url", "", "从运行中的实例拉取配置")
	expect := fs.String("expect", "", "期望出口地区代码，例如 us")
	offline := fs.Bool("offline", false, "跳过需要联网的检查")
	asJSON := fs.Bool("json", false, "以 JSON 输出")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	var text string
	if *configPath != "" {
		b, err := os.ReadFile(*configPath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "读取配置失败: %v\n", err)
			return 2
		}
		text = string(b)
	}
	if *configURL != "" {
		resp, err := http.Get(*configURL)
		if err != nil {
			fmt.Fprintf(os.Stderr, "拉取配置失败: %v\n", err)
			return 2
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		text = string(b)
	}

	rep := doctor.Run(context.Background(), doctor.Options{
		Config:       text,
		ExpectRegion: *expect,
		SkipNetwork:  *offline,
	})
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(rep)
	} else {
		rep.Print(os.Stdout)
	}
	return rep.ExitCode
}
