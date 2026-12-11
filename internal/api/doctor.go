package api

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"subclean/internal/doctor"
)

type doctorReq struct {
	Config  string `json:"config"`
	Expect  string `json:"expect"`
	Offline bool   `json:"offline"`
}

// handleDoctor 执行配置 + 本机自检。
func (s *Server) handleDoctor(w http.ResponseWriter, r *http.Request) {
	var req doctorReq
	if r.Method == http.MethodPost {
		_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req)
	}
	if v := r.URL.Query().Get("expect"); v != "" && req.Expect == "" {
		req.Expect = v
	}
	if r.URL.Query().Get("offline") == "1" {
		req.Offline = true
	}

	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()

	rep := doctor.Run(ctx, doctor.Options{
		Config:       req.Config,
		ExpectRegion: req.Expect,
		SkipNetwork:  req.Offline,
	})
	writeJSON(w, http.StatusOK, rep)
}
