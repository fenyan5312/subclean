package clean

import (
	"strings"
	"unicode"
)

type regionRule struct {
	flag     string
	keywords []string
}

// 按「最长关键词优先」匹配，避免 "美国" 抢走 "美国-洛杉矶"。
var regionRules = []regionRule{
	{"🇭🇰", []string{"香港", "hongkong", "hong kong", "hk", "hkg"}},
	{"🇹🇼", []string{"台湾", "台灣", "taiwan", "tw", "tpe", "台北"}},
	{"🇯🇵", []string{"日本", "japan", "jp", "tokyo", "东京", "東京", "osaka", "大阪", "nrt", "kix"}},
	{"🇸🇬", []string{"新加坡", "狮城", "獅城", "singapore", "sg", "sin"}},
	{"🇺🇸", []string{"美国", "美國", "united states", "usa", "us", "los angeles", "洛杉矶", "洛杉磯", "seattle", "西雅图", "silicon", "硅谷", "new york", "纽约", "dallas", "ashburn", "san jose", "圣何塞", "phoenix", "lax", "sjc", "sea", "nyc", "iad"}},
	{"🇰🇷", []string{"韩国", "韓國", "korea", "kr", "seoul", "首尔", "首爾", "icn"}},
	{"🇬🇧", []string{"英国", "英國", "united kingdom", "uk", "gb", "london", "伦敦", "倫敦"}},
	{"🇩🇪", []string{"德国", "德國", "germany", "de", "frankfurt", "法兰克福"}},
	{"🇫🇷", []string{"法国", "法國", "france", "fr", "paris", "巴黎"}},
	{"🇳🇱", []string{"荷兰", "荷蘭", "netherlands", "nl", "amsterdam", "阿姆斯特丹"}},
	{"🇷🇺", []string{"俄罗斯", "俄羅斯", "russia", "ru", "moscow", "莫斯科"}},
	{"🇨🇦", []string{"加拿大", "canada", "ca", "toronto", "多伦多", "montreal", "蒙特利尔"}},
	{"🇦🇺", []string{"澳大利亚", "澳洲", "australia", "au", "sydney", "悉尼"}},
	{"🇮🇳", []string{"印度", "india", "in", "mumbai", "孟买"}},
	{"🇹🇷", []string{"土耳其", "turkey", "tr", "istanbul", "伊斯坦布尔"}},
	{"🇧🇷", []string{"巴西", "brazil", "br", "sao paulo", "圣保罗"}},
	{"🇦🇷", []string{"阿根廷", "argentina", "ar", "buenos aires"}},
	{"🇲🇾", []string{"马来西亚", "馬來西亞", "malaysia", "my", "kuala lumpur", "吉隆坡"}},
	{"🇹🇭", []string{"泰国", "泰國", "thailand", "th", "bangkok", "曼谷"}},
	{"🇻🇳", []string{"越南", "vietnam", "vn", "hanoi", "河内"}},
	{"🇵🇭", []string{"菲律宾", "菲律賓", "philippines", "ph", "manila", "马尼拉"}},
	{"🇮🇩", []string{"印尼", "印度尼西亚", "indonesia", "id", "jakarta", "雅加达"}},
	{"🇦🇪", []string{"阿联酋", "迪拜", "dubai", "uae", "ae"}},
	{"🇿🇦", []string{"南非", "south africa", "za", "johannesburg"}},
	{"🇨🇭", []string{"瑞士", "switzerland", "ch", "zurich", "苏黎世"}},
	{"🇸🇪", []string{"瑞典", "sweden", "se", "stockholm", "斯德哥尔摩"}},
	{"🇮🇹", []string{"意大利", "italy", "it", "milan", "米兰"}},
	{"🇪🇸", []string{"西班牙", "spain", "es", "madrid", "马德里"}},
	{"🇵🇱", []string{"波兰", "poland", "pl", "warsaw", "华沙"}},
	{"🇺🇦", []string{"乌克兰", "ukraine", "ua", "kyiv", "基辅"}},
	{"🇮🇱", []string{"以色列", "israel", "il", "tel aviv", "特拉维夫"}},
	{"🇨🇳", []string{"中国", "中國", "china", "cn", "回国", "回國", "上海", "北京", "广州", "廣州", "深圳", "杭州", "成都", "南京"}},
}

var allFlags = func() []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(regionRules))
	for _, r := range regionRules {
		if !seen[r.flag] {
			seen[r.flag] = true
			out = append(out, r.flag)
		}
	}
	return out
}()

// startsWithEmoji 判断名称是否已带国旗/地区标记。
func startsWithEmoji(name string) bool {
	for _, f := range allFlags {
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
	lower := strings.ToLower(name)
	best := ""
	bestLen := 0
	for _, rule := range regionRules {
		for _, kw := range rule.keywords {
			if len(kw) <= bestLen {
				continue
			}
			if strings.Contains(lower, kw) {
				best = rule.flag
				bestLen = len(kw)
			}
		}
	}
	return best
}
