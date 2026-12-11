package emit

import "errors"

// 渲染层通用错误。
var (
	ErrNoNode       = errors.New("没有可用节点")
	ErrEmptyConfig  = errors.New("生成的配置为空")
	ErrInvalidGroup = errors.New("代理组配置无效")
)
