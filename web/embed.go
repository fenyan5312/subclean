// Package web 内嵌控制台静态资源。
package web

import "embed"

//go:embed index.html app.js style.css theme-init.js favicon.svg
var FS embed.FS
