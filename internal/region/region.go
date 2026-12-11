// Package region 提供节点名称 → 国家/地区识别。
//
// 识别只依赖节点名关键词（最长匹配优先）。这是有意的取舍：
// 不引入 GeoIP 数据库、不对节点发探测请求，代价是命名不规范的节点会识别不出。
package region

import "strings"

// Info 描述一个地区。
type Info struct {
	Code     string // ISO 3166-1 alpha-2 小写：us / jp / hk ...
	Flag     string
	Name     string
	Keywords []string
}

// All 是地区表，顺序即默认优先级参考（越靠前越常用）。
var All = []Info{
	{"hk", "🇭🇰", "香港", []string{"香港", "hongkong", "hong kong", "hk", "hkg"}},
	{"tw", "🇹🇼", "台湾", []string{"台湾", "台灣", "taiwan", "tw", "tpe", "台北"}},
	{"jp", "🇯🇵", "日本", []string{"日本", "japan", "jp", "tokyo", "东京", "東京", "osaka", "大阪", "nrt", "kix"}},
	{"sg", "🇸🇬", "新加坡", []string{"新加坡", "狮城", "獅城", "singapore", "sg", "sin"}},
	{"us", "🇺🇸", "美国", []string{"美国", "美國", "united states", "usa", "us", "los angeles", "洛杉矶", "洛杉磯", "seattle", "西雅图", "silicon", "硅谷", "new york", "纽约", "dallas", "ashburn", "san jose", "圣何塞", "phoenix", "lax", "sjc", "sea", "nyc", "iad"}},
	{"kr", "🇰🇷", "韩国", []string{"韩国", "韓國", "korea", "kr", "seoul", "首尔", "首爾", "icn"}},
	{"gb", "🇬🇧", "英国", []string{"英国", "英國", "united kingdom", "uk", "gb", "london", "伦敦", "倫敦"}},
	{"de", "🇩🇪", "德国", []string{"德国", "德國", "germany", "de", "frankfurt", "法兰克福"}},
	{"fr", "🇫🇷", "法国", []string{"法国", "法國", "france", "fr", "paris", "巴黎"}},
	{"nl", "🇳🇱", "荷兰", []string{"荷兰", "荷蘭", "netherlands", "nl", "amsterdam", "阿姆斯特丹"}},
	{"ru", "🇷🇺", "俄罗斯", []string{"俄罗斯", "俄羅斯", "russia", "ru", "moscow", "莫斯科"}},
	{"ca", "🇨🇦", "加拿大", []string{"加拿大", "canada", "ca", "toronto", "多伦多", "montreal", "蒙特利尔"}},
	{"au", "🇦🇺", "澳大利亚", []string{"澳大利亚", "澳洲", "australia", "au", "sydney", "悉尼"}},
	{"in", "🇮🇳", "印度", []string{"印度", "india", "in", "mumbai", "孟买"}},
	{"tr", "🇹🇷", "土耳其", []string{"土耳其", "turkey", "tr", "istanbul", "伊斯坦布尔"}},
	{"br", "🇧🇷", "巴西", []string{"巴西", "brazil", "br", "sao paulo", "圣保罗"}},
	{"ar", "🇦🇷", "阿根廷", []string{"阿根廷", "argentina", "ar", "buenos aires"}},
	{"my", "🇲🇾", "马来西亚", []string{"马来西亚", "馬來西亞", "malaysia", "my", "kuala lumpur", "吉隆坡"}},
	{"th", "🇹🇭", "泰国", []string{"泰国", "泰國", "thailand", "th", "bangkok", "曼谷"}},
	{"vn", "🇻🇳", "越南", []string{"越南", "vietnam", "vn", "hanoi", "河内"}},
	{"ph", "🇵🇭", "菲律宾", []string{"菲律宾", "菲律賓", "philippines", "ph", "manila", "马尼拉"}},
	{"id", "🇮🇩", "印尼", []string{"印尼", "印度尼西亚", "indonesia", "id", "jakarta", "雅加达"}},
	{"ae", "🇦🇪", "阿联酋", []string{"阿联酋", "迪拜", "dubai", "uae", "ae"}},
	{"za", "🇿🇦", "南非", []string{"南非", "south africa", "za", "johannesburg"}},
	{"ch", "🇨🇭", "瑞士", []string{"瑞士", "switzerland", "ch", "zurich", "苏黎世"}},
	{"se", "🇸🇪", "瑞典", []string{"瑞典", "sweden", "se", "stockholm", "斯德哥尔摩"}},
	{"it", "🇮🇹", "意大利", []string{"意大利", "italy", "it", "milan", "米兰"}},
	{"es", "🇪🇸", "西班牙", []string{"西班牙", "spain", "es", "madrid", "马德里"}},
	{"pl", "🇵🇱", "波兰", []string{"波兰", "poland", "pl", "warsaw", "华沙"}},
	{"ua", "🇺🇦", "乌克兰", []string{"乌克兰", "ukraine", "ua", "kyiv", "基辅"}},
	{"il", "🇮🇱", "以色列", []string{"以色列", "israel", "il", "tel aviv", "特拉维夫"}},
	{"nz", "🇳🇿", "新西兰", []string{"新西兰", "新西蘭", "new zealand", "nz", "auckland", "奥克兰"}},
	{"ie", "🇮🇪", "爱尔兰", []string{"爱尔兰", "愛爾蘭", "ireland", "ie", "dublin", "都柏林"}},
	{"kz", "🇰🇿", "哈萨克斯坦", []string{"哈萨克", "哈薩克", "kazakhstan", "almaty", "kz"}},
	{"by", "🇧🇾", "白俄罗斯", []string{"白俄罗斯", "白俄羅斯", "belarus", "minsk"}},
	{"mx", "🇲🇽", "墨西哥", []string{"墨西哥", "mexico"}},
	{"mo", "🇲🇴", "澳门", []string{"澳门", "澳門", "macau", "macao"}},
	{"cn", "🇨🇳", "中国", []string{"中国", "中國", "china", "cn", "回国", "回國", "上海", "北京", "广州", "廣州", "深圳", "杭州", "成都", "南京"}},
}

var byCode = func() map[string]Info {
	m := make(map[string]Info, len(All))
	for _, r := range All {
		m[r.Code] = r
	}
	return m
}()

// Of 返回名称命中的地区；未命中返回零值。
func Of(name string) Info {
	lower := strings.ToLower(name)
	best := Info{}
	bestLen := 0
	for _, r := range All {
		for _, kw := range r.Keywords {
			if len(kw) <= bestLen {
				continue
			}
			if strings.Contains(lower, kw) {
				best = r
				bestLen = len(kw)
			}
		}
	}
	return best
}

// Code 返回地区代码；未命中返回空串。
func Code(name string) string { return Of(name).Code }

// ByCode 按代码查地区。
func ByCode(code string) (Info, bool) {
	r, ok := byCode[strings.ToLower(code)]
	return r, ok
}

// Flags 返回全部旗帜，供 emoji 去重使用。
func Flags() []string {
	out := make([]string, 0, len(All))
	seen := map[string]bool{}
	for _, r := range All {
		if !seen[r.Flag] {
			seen[r.Flag] = true
			out = append(out, r.Flag)
		}
	}
	return out
}
