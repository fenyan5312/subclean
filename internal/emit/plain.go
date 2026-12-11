package emit

import (
	"encoding/base64"
	"net/url"
	"strings"

	"subclean/internal/model"
)

type plainMode int

const (
	plainAll plainMode = iota
	plainV2Ray
	plainSS
	plainSSR
	plainTrojan
)

// uriName 提取原始 URI 里携带的节点名（用于判断是否需要重建）。
func uriName(raw string) string {
	if i := strings.IndexByte(raw, '#'); i >= 0 {
		if d, err := url.PathUnescape(raw[i+1:]); err == nil {
			return d
		}
		return raw[i+1:]
	}
	return ""
}

func renderPlain(nodes []model.Node, mode plainMode, opt Options) ([]byte, error) {
	if mode == plainV2Ray {
		kept := make([]model.Node, 0, len(nodes))
		for _, n := range nodes {
			if n.Type == model.TypeVMess || n.Type == model.TypeVLESS {
				kept = append(kept, n)
			}
		}
		nodes = kept
	}
	lines := make([]string, 0, len(nodes))
	for _, n := range nodes {
		uri := n.Raw
		if uri == "" || uriName(uri) != n.Name {
			uri = n.ToURI()
		}
		if uri == "" {
			continue
		}
		lines = append(lines, uri)
	}
	if len(lines) == 0 {
		return nil, ErrNoNode
	}
	text := strings.Join(lines, "\n") + "\n"
	if opt.List {
		return []byte(text), nil
	}
	return []byte(base64.StdEncoding.EncodeToString([]byte(text))), nil
}
