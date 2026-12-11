package clean

import (
	"strings"
	"unicode"

	"subclean/internal/region"
)

// startsWithEmoji 判断名称是否已带国旗/地区标记。
func startsWithEmoji(name string) bool {
	for _, f := range region.Flags() {
		if strings.HasPrefix(name, f) {
			return true
		}
	}
	for _, r := range name {
		if unicode.Is(unicode.So, r) || unicode.Is(unicode.Sk, r) {
			return true
		}
		if r == ' ' {
			continue
		}
		break
	}
	return false
}

// RegionFlag 返回名称命中的地区旗帜；未命中返回空串。
func RegionFlag(name string) string {
	return region.Of(name).Flag
}
