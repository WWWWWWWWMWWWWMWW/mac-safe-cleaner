#!/usr/bin/env bash
# ==============================================================================
# Mac 通用安全清理工具 — 启动器
# 双击即可在浏览器中打开本地可视化界面（仅本机可访问，退出即关闭服务）
# ==============================================================================

set -u

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
SERVER_PY="$SCRIPT_DIR/app/server.py"
CLI_FALLBACK="$SCRIPT_DIR/app/cli_fallback.command"

if command -v python3 >/dev/null 2>&1 && [ -f "$SERVER_PY" ]; then
  exec python3 -B "$SERVER_PY" "$@"
else
  echo "当前电脑未检测到 python3，自动切换为命令行安全清理版..."
  echo ""
  exec /bin/bash "$CLI_FALLBACK" "$@"
fi
