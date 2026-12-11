package api

import (
	"net/http"

	"subclean/internal/policy"
	"subclean/internal/reach"
	"subclean/internal/region"
)

// serviceView 在服务定义上补充「支持地区」列表，
// 前端据此把不支持的地区渲染成红色禁选项（仍然显示，但不允许选择）。
type serviceView struct {
	policy.Service
	Supported []string `json:"supported"`
	Probe     string   `json:"probe,omitempty"`
}

// handleServices 返回服务清单、分类结构、可选地区与默认启用集。
func (s *Server) handleServices(w http.ResponseWriter, r *http.Request) {
	regions := make([]map[string]string, 0, len(region.All))
	for _, rg := range region.All {
		regions = append(regions, map[string]string{
			"code": rg.Code, "flag": rg.Flag, "name": rg.Name,
		})
	}

	views := make([]serviceView, 0, len(policy.Services))
	for _, svc := range policy.Services {
		views = append(views, serviceView{Service: svc, Supported: svc.SupportedRegions(), Probe: reach.Probes[svc.ID]})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"services":        views,
		"regions":         regions,
		"categories":      policy.Grouped(),
		"default_enabled": policy.DefaultEnabled,
	})
}
