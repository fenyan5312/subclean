package api

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"subclean/internal/policy"
	"subclean/internal/reach"
)

type reachReq struct {
	Proxy   string   `json:"proxy"`
	IDs     []string `json:"ids"`
	Timeout int      `json:"timeout"`
	URLs    []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
		URL  string `json:"url"`
	} `json:"urls"`
}

type reachResp struct {
	Proxy   string         `json:"proxy"`
	Direct  bool           `json:"direct"`
	Results []reach.Result `json:"results"`
	Probes  []reach.Target `json:"probes"`
}

// handleReach 从本机（可选经内网代理）探测平台可达性。
func (s *Server) handleReach(w http.ResponseWriter, r *http.Request) {
	var req reachReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req); err != nil {
		writeError(w, badRequest("请求体不是合法 JSON。"))
		return
	}

	targets := make([]reach.Target, 0, 24)
	for _, u := range req.URLs {
		// 只允许 http(s)，避免被当成任意协议探针
		l := strings.ToLower(strings.TrimSpace(u.URL))
		if !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
			continue
		}
		targets = append(targets, reach.Target{ID: u.ID, Name: u.Name, URL: u.URL})
	}
	if len(req.IDs) > 0 {
		t, missing := reach.TargetsFor(req.IDs)
		_ = missing
		targets = append(targets, t...)
	}
	if len(targets) == 0 {
		ids := append([]string(nil), policy.DefaultEnabled...)
		t, _ := reach.TargetsFor(ids)
		targets = t
	}
	if len(targets) > 32 {
		targets = targets[:32]
	}

	timeout := time.Duration(req.Timeout) * time.Second
	if timeout < 3*time.Second {
		timeout = 8 * time.Second
	}
	if timeout > 20*time.Second {
		timeout = 20 * time.Second
	}

	ctx, cancel := context.WithTimeout(r.Context(), 70*time.Second)
	defer cancel()

	results, err := reach.Run(ctx, reach.Options{
		Proxy:   req.Proxy,
		Targets: targets,
		Timeout: timeout,
	})
	if err != nil {
		writeError(w, badRequest("可达性测试失败："+err.Error()))
		return
	}
	writeJSON(w, http.StatusOK, reachResp{
		Proxy:   req.Proxy,
		Direct:  strings.TrimSpace(req.Proxy) == "",
		Results: results,
		Probes:  reach.AllTargets(),
	})
}
