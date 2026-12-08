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
  # 启动前快速检查 Git 远端是否有新版本（最多等 5 秒，离线或有本地改动自动跳过）
  if [ -d "$SCRIPT_DIR/.git" ] && [ "${SKIP_AUTO_UPDATE:-0}" != "1" ]; then
    python3 -B "$SERVER_PY" --auto-update-only || true
    chmod +x "$SCRIPT_DIR/双击开始清理.command" "$SERVER_PY" "$CLI_FALLBACK" 2>/dev/null || true
  fi
  exec python3 -B "$SERVER_PY" "$@"
else
  echo "当前电脑未检测到 python3，自动切换为命令行安全清理版..."
  echo ""
  exec /bin/bash "$CLI_FALLBACK" "$@"
fi
