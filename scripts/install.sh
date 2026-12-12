#!/usr/bin/env bash
# Xiao9clean 本地一键安装（Linux / macOS）
#
# 用法：
#   bash install.sh
#   bash install.sh --port 8080 --dir "$HOME/.local/share/xiao9clean"
#   bash install.sh --from-source --repo /path/to/subclean
#
# 做四件事：拿到二进制 → 建数据目录 → 注册开机自启 → 启动并验证 /api/health。

set -euo pipefail

APP="Xiao9clean"
OWNER="fenyan5312"
REPO="subclean"
PORT=8080
BIND="127.0.0.1"
DIR=""
SRC=""
TAG="latest"
FROM_SOURCE=0
MIRROR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --port) PORT="$2"; shift 2 ;;
    --bind) BIND="$2"; shift 2 ;;
    --dir) DIR="$2"; shift 2 ;;
    --repo) SRC="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    --mirror) MIRROR="$2"; shift 2 ;;
    --from-source) FROM_SOURCE=1; shift ;;
    -h|--help) sed -n '2,12p' "$0"; exit 0 ;;
    *) echo "未知参数：$1" >&2; exit 2 ;;
  esac
done

say()  { printf '\033[36m==> %s\033[0m\n' "$*"; }
ok()   { printf '\033[32m  OK  %s\033[0m\n' "$*"; }
warn() { printf '\033[33m  !!  %s\033[0m\n' "$*"; }

if [[ -z "$DIR" ]]; then
  DIR="$HOME/.local/share/xiao9clean"
fi
BIN_DIR="$DIR/bin"
DATA_DIR="$DIR/data"
mkdir -p "$BIN_DIR" "$DATA_DIR"
EXE="$BIN_DIR/subclean"
say "安装目录：$DIR"

# ---------- 1. 拿二进制 ----------
detect_os() {
  case "$(uname -s)" in
    Darwin) echo "darwin" ;;
    Linux) echo "linux" ;;
    *) echo "unsupported" ;;
  esac
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    arm64|aarch64) echo "arm64" ;;
    *) echo "unsupported" ;;
  esac
}

build_from_source() {
  command -v go >/dev/null 2>&1 || { echo "没找到 go，无法源码构建" >&2; exit 1; }
  [[ -n "$SRC" ]] || { echo "--from-source 需要 --repo <项目路径>" >&2; exit 1; }
  say "从源码构建：$SRC"
  ( cd "$SRC" && go build -o "$EXE" ./cmd/subclean )
  ok "已构建 $EXE"
}

if [[ "$FROM_SOURCE" == "1" ]]; then
  build_from_source
elif [[ -x "$EXE" ]]; then
  ok "已有二进制，跳过下载：$EXE"
else
  OS="$(detect_os)"; ARCH="$(detect_arch)"
  if [[ "$OS" == "unsupported" || "$ARCH" == "unsupported" ]]; then
    echo "不支持的平台：$(uname -s)/$(uname -m)" >&2; exit 1
  fi
  ASSET="subclean-${OS}-${ARCH}"
  if [[ "$TAG" == "latest" ]]; then
    URL="https://github.com/$OWNER/$REPO/releases/latest/download/$ASSET"
  else
    URL="https://github.com/$OWNER/$REPO/releases/download/$TAG/$ASSET"
  fi
  [[ -n "$MIRROR" ]] && URL="${MIRROR%/}/$URL"
  say "下载 $ASSET"
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 2 -o "$EXE" "$URL"
  else
    wget -O "$EXE" "$URL"
  fi
  chmod +x "$EXE"
  ok "已下载 $EXE"
fi

# ---------- 2. 启动 ----------
health() {
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 5 "http://127.0.0.1:$PORT/api/health" 2>/dev/null || true
  else
    wget -qO- --timeout=5 "http://127.0.0.1:$PORT/api/health" 2>/dev/null || true
  fi
}

LOG="$DIR/web.log"
say "启动服务 $BIND:$PORT"
if health | grep -q '"ok":true'; then
  warn "端口 $PORT 已有实例在跑，复用现有实例。"
else
  nohup "$EXE" -addr "$BIND:$PORT" -data "$DATA_DIR" >>"$LOG" 2>&1 &
  echo $! > "$DIR/subclean.pid"
  sleep 1
fi

BODY=""
for _ in $(seq 1 15); do
  BODY="$(health)"
  [[ "$BODY" == *'"ok":true'* ]] && break
  sleep 0.7
done
if [[ "$BODY" != *'"ok":true'* ]]; then
  echo "服务没有起来，看日志：$LOG" >&2; exit 1
fi
ok "健康检查通过：$BODY"

# ---------- 3. 开机自启 ----------
if command -v systemctl >/dev/null 2>&1 && systemctl --user show-environment >/dev/null 2>&1; then
  UNIT_DIR="$HOME/.config/systemd/user"
  mkdir -p "$UNIT_DIR"
  cat > "$UNIT_DIR/xiao9clean.service" <<EOF
[Unit]
Description=Xiao9clean subscription cleaner
After=network.target

[Service]
ExecStart=$EXE -addr $BIND:$PORT -data $DATA_DIR
Restart=on-failure
WorkingDirectory=$DIR

[Install]
WantedBy=default.target
EOF
  systemctl --user daemon-reload
  systemctl --user enable --now xiao9clean.service >/dev/null 2>&1 || warn "systemd 启用失败，可手动：systemctl --user enable --now xiao9clean"
  ok "已注册 systemd 用户服务：xiao9clean"
else
  warn "没有 systemd --user，未配置自启。需要时手动运行：$EXE -addr $BIND:$PORT -data $DATA_DIR"
fi

echo
printf '\033[32m安装完成\033[0m\n'
echo "  访问地址 : http://$BIND:$PORT"
echo "  程序     : $EXE"
echo "  数据目录 : $DATA_DIR"
echo "  日志     : $LOG"
