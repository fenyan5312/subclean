# 把这段发给 AI，让它帮你装好（本地 127.0.0.1）

> 用法：把下面 `---` 之间的整段复制给你的 AI（Claude Code / Codex / Cursor / 任意能执行命令的助手），
> 它就会在本机装好 Xiao9clean，并给你一个 `http://127.0.0.1:8080` 的地址。

---

**任务**：在本机安装并启动 Xiao9clean（订阅清洗台），只监听 `127.0.0.1:8080`，装完验证健康检查通过。

**环境**：Windows 用 PowerShell，Linux/macOS 用 bash。不需要管理员/root，不要改防火墙，不要动本机已有的其他服务。

**安装（二选一）**：

1. 如果本机有这个仓库（目录名通常是 `订阅清洗定制`，含 `go.mod`）：
   - Windows：`powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1`
   - Linux/macOS：`bash ./scripts/install.sh`
2. 如果没有仓库，直接下载发布包：
   - Windows amd64：`https://github.com/fenyan5312/subclean/releases/latest/download/subclean-windows-amd64.exe`
   - Linux amd64：`https://github.com/fenyan5312/subclean/releases/latest/download/subclean-linux-amd64`
   - macOS arm64：`https://github.com/fenyan5312/subclean/releases/latest/download/subclean-darwin-arm64`
   - 其它架构把后缀换成 `-arm64` 或 `-darwin-amd64`。

**启动参数**（数据目录自己建，别用临时目录）：

```
subclean -addr 127.0.0.1:8080 -data <数据目录>
```

Windows 数据目录建议 `%LOCALAPPDATA%\Xiao9clean\data`，Linux/macOS 建议 `~/.local/share/xiao9clean/data`。

**验收**（必须真跑，把输出贴给我）：

1. `GET http://127.0.0.1:8080/api/health` → 200，且 `ok=true`、`engine.version` 以 `Xiao9clean` 开头。
2. `GET http://127.0.0.1:8080/` → 200，页面标题含 `Xiao9clean`。
3. 用一份本地订阅验证转换：`GET http://127.0.0.1:8080/sub?target=clash&url=<订阅地址>` → 200 且返回 YAML。

**最后告诉我**：访问地址、程序路径、数据目录、日志路径，以及第 1–3 条的真实输出。

**注意**：只监听 127.0.0.1，不要改成 0.0.0.0，不要开公网端口。

---

## 装好之后：导入本地聚合的多种订阅

Xiao9clean 支持三种本地来源，`url` 参数可以用 `|` 或换行分隔多个：

| 来源写法 | 说明 |
|---|---|
| `http://127.0.0.1:25500/sub?token=x` | 本机订阅聚合器 / 转换器（不用写 `http://` 也行） |
| `127.0.0.1:25500/sub?token=x` | 同上，自动补 `http://` |
| `file:///C:/subs/list.txt` 或 `C:\subs\list.txt` | 本地清单文件，一行一条订阅地址 |
| `file:///home/me/subs.txt` | Linux/macOS 本地清单 |

清单文件长这样（每行一条订阅，`#` 开头是注释）：

```
# 我的本地订阅清单
http://127.0.0.1:25500/sub?token=airport-a
http://127.0.0.1:25500/sub?token=airport-b
https://example.com/api/v1/client/subscribe?token=c
```

点「预览转换」时会把清单里的每条订阅都拉下来合并、清洗，再按你选的客户端格式生成一份配置。

命令行等价写法：

```
http://127.0.0.1:8080/sub?target=clash&url=file:///C:/subs/list.txt
```
