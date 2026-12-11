package api

import (
	"encoding/json"
	"net/http"
	"strings"

	"subclean/internal/rules"
	"subclean/internal/store"
)

const maxConfigBytes = 512 * 1024

type shortenReq struct {
	URL string `json:"url"`
}

type configReq struct {
	Content string `json:"content"`
}

// handleShorten 保存长链接并返回短链。
func (s *Server) handleShorten(w http.ResponseWriter, r *http.Request) {
	var req shortenReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req); err != nil {
		writeError(w, badRequest("请求体不是合法 JSON。"))
		return
	}
	target := strings.TrimSpace(req.URL)
	l := strings.ToLower(target)
	if !strings.HasPrefix(l, "http://") && !strings.HasPrefix(l, "https://") {
		writeError(w, badRequest("短链只支持 http(s) 链接。"))
		return
	}
	if len(target) > 8192 {
		writeError(w, badRequest("链接过长，无法生成短链（上限 8192 字符）。"))
		return
	}
	id := store.NewID()
	if err := s.Store.SaveShort(id, target); err != nil {
		writeError(w, internal("短链保存失败："+err.Error()))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"id":  id,
		"url": strings.TrimRight(baseURLOf(r), "/") + "/s/" + id,
	})
}

// handleShortRedirect 跳转到原始链接。
func (s *Server) handleShortRedirect(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/s/")
	id = strings.TrimSuffix(id, "/")
	if !store.ValidID(id) {
		writeError(w, &APIError{Status: 404, Message: "短链不存在或已失效。"})
		return
	}
	target, ok := s.Store.Short(id)
	if !ok {
		writeError(w, &APIError{Status: 404, Message: "短链不存在或已失效。"})
		return
	}
	http.Redirect(w, r, target, http.StatusFound)
}

// handleConfigUpload 接收自定义 INI 并落盘。
func (s *Server) handleConfigUpload(w http.ResponseWriter, r *http.Request) {
	var req configReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBodyBytes)).Decode(&req); err != nil {
		writeError(w, badRequest("请求体不是合法 JSON。"))
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeError(w, badRequest("规则配置内容为空。"))
		return
	}
	if len(req.Content) > maxConfigBytes {
		writeError(w, badRequest("规则配置不能超过 512 KB。"))
		return
	}
	if _, err := rules.ParseINI(req.Content); err != nil {
		writeError(w, badRequest("规则配置格式不正确："+err.Error()))
		return
	}
	id := store.NewID()
	if err := s.Store.SaveConfig(id, req.Content); err != nil {
		writeError(w, internal("规则配置保存失败："+err.Error()))
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{
		"id":  id,
		"url": strings.TrimRight(baseURLOf(r), "/") + "/configs/" + id + ".ini",
	})
}

// handleConfigGet 返回上传的 INI。
func (s *Server) handleConfigGet(w http.ResponseWriter, r *http.Request) {
	p := strings.TrimPrefix(r.URL.Path, "/configs/")
	id := strings.TrimSuffix(p, ".ini")
	if !store.ValidID(id) {
		writeError(w, &APIError{Status: 404, Message: "规则配置不存在。"})
		return
	}
	content, ok := s.Store.Config(id)
	if !ok {
		writeError(w, &APIError{Status: 404, Message: "规则配置不存在。"})
		return
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(content))
}
