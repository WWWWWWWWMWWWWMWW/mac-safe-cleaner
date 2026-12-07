#!/usr/bin/env bash
# ==============================================================================
# Mac 通用安全清理工具（团队分享版）
# 原则：
#   1. 启动默认只读扫描，绝不擅自删除任何文件
#   2. 严格白名单机制，只清理可自动重建的缓存与过期日志
#   3. 永不触碰桌面、文稿、下载目录、代码仓库、微信/飞书聊天记录、登录态与凭据
#   4. 兼容 macOS 自带 Bash 3.2，零外部依赖，双击或终端均可运行
#
# 用法：
#   双击运行，或在终端执行：
#     ./安全清理缓存.command              # 交互式扫描与清理
#     ./安全清理缓存.command --scan       # 仅只读扫描并输出报告后退出
#     ./安全清理缓存.command --dry-run    # 演练模式（模拟清理，不删任何文件）
# ==============================================================================

set -u

VERSION="1.0.0"
DRY_RUN=0
SCAN_ONLY=0
LOG_FILE="$HOME/.safe-clean.log"
LOG_RETENTION_DAYS=7

# 解析命令行参数
for arg in "$@"; do
  case "$arg" in
    --dry-run|-n)
      DRY_RUN=1
      ;;
    --scan|--scan-only|-s)
      SCAN_ONLY=1
      ;;
    --help|-h)
      echo "Mac 通用安全清理工具 v${VERSION}"
      echo ""
      echo "用法："
      echo "  $0              交互式扫描并按编号选择清理"
      echo "  $0 --scan       仅执行只读扫描并输出占用报告"
      echo "  $0 --dry-run    演练模式（完整流程，但不删除任何真实文件）"
      echo "  $0 --help       显示帮助信息"
      exit 0
      ;;
    *)
      echo "未知参数：$arg（使用 --help 查看用法）"
      exit 1
      ;;
  esac
done

# 仅在终端输出颜色
if [ -t 1 ]; then
  C_RESET='\033[0m'
  C_BOLD='\033[1m'
  C_DIM='\033[2m'
  C_GREEN='\033[32m'
  C_YELLOW='\033[33m'
  C_RED='\033[31m'
  C_CYAN='\033[36m'
else
  C_RESET=''
  C_BOLD=''
  C_DIM=''
  C_GREEN=''
  C_YELLOW=''
  C_RED=''
  C_CYAN=''
fi

# 检查运行环境
if [ "$(uname -s)" != "Darwin" ]; then
  printf "${C_RED}错误：本工具仅适用于 macOS 系统。${C_RESET}\n"
  exit 1
fi

# 格式化 KB 为人类可读大小
format_kb() {
  local kb="${1:-0}"
  awk -v k="$kb" 'BEGIN {
    if (k >= 1048576) printf "%.2f GB", k / 1048576;
    else if (k >= 1024) printf "%.1f MB", k / 1024;
    else printf "%d KB", k;
  }'
}

# 获取单个路径占用（单位 KB；不存在或无权限则返回 0）
path_size_kb() {
  local target="$1"
  if [ -e "$target" ]; then
    du -sk "$target" 2>/dev/null | awk '{print $1+0}'
  else
    echo 0
  fi
}

# 计算“|”分隔的多个路径总大小（KB）
paths_total_kb() {
  local list="$1"
  local total=0
  local old_ifs="$IFS"
  IFS='|'
  for p in $list; do
    [ -z "$p" ] && continue
    if [ -e "$p" ]; then
      local s
      s=$(path_size_kb "$p")
      total=$((total + s))
    fi
  done
  IFS="$old_ifs"
  echo "$total"
}

# 计算 ~/Library/Logs 中超过 N 天的文件总大小（KB）
old_logs_size_kb() {
  local log_dir="$HOME/Library/Logs"
  local total=0
  if [ -d "$log_dir" ]; then
    total=$(find "$log_dir" -type f -mtime +"$LOG_RETENTION_DAYS" -exec du -sk {} + 2>/dev/null | awk '{sum+=$1} END {print sum+0}')
  fi
  echo "${total:-0}"
}

# 路径安全护栏：拒绝任何危险路径
is_safe_target_path() {
  local p="$1"
  [ -z "$p" ] && return 1
  case "$p" in
    "/"|"$HOME"|"$HOME/"|"$HOME/Desktop"*|"$HOME/Documents"*|"$HOME/Downloads"*|"$HOME/Movies"*|"$HOME/Music"*|"$HOME/Pictures"*|"$HOME/.ssh"*|"$HOME/Library"|"$HOME/Library/"|"$HOME/Library/Caches"|"$HOME/Library/Caches/"|"$HOME/Library/Application Support"|"$HOME/Library/Application Support/"|"$HOME/Library/Keychains"*)
      return 1
      ;;
  esac
  # 必须位于 $HOME/ 之下
  case "$p" in
    "$HOME/"*)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

# 安全清空目录内文件（保留目录本身），或删除单个白名单文件
clean_path_safe() {
  local p="$1"
  if ! is_safe_target_path "$p"; then
    printf "  ${C_RED}[护栏拦截] 拒绝操作受保护路径：%s${C_RESET}\n" "$p"
    return 1
  fi
  if [ ! -e "$p" ]; then
    return 0
  fi

  local before_kb
  before_kb=$(path_size_kb "$p")

  if [ "$DRY_RUN" -eq 1 ]; then
    printf "  ${C_CYAN}[演练] 将清理：%s（约 %s）${C_RESET}\n" "$p" "$(format_kb "$before_kb")"
    return 0
  fi

  if [ -d "$p" ]; then
    # 清空目录内的所有子项（含隐藏文件），保留目录本身避免部分 App 找不到目录
    find "$p" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + 2>/dev/null || true
  else
    rm -f -- "$p" 2>/dev/null || true
  fi

  local after_kb freed_kb
  after_kb=$(path_size_kb "$p")
  freed_kb=$((before_kb - after_kb))
  [ "$freed_kb" -lt 0 ] && freed_kb=0
  printf "[%s] CLEAN %s | freed=%s KB\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$p" "$freed_kb" >> "$LOG_FILE" 2>/dev/null || true
  return 0
}

# 安全清理超过 N 天的用户日志
clean_old_logs_safe() {
  local log_dir="$HOME/Library/Logs"
  [ ! -d "$log_dir" ] && return 0

  if [ "$DRY_RUN" -eq 1 ]; then
    local kb
    kb=$(old_logs_size_kb)
    printf "  ${C_CYAN}[演练] 将清理 %s 中超过 %d 天的日志文件（约 %s）${C_RESET}\n" "$log_dir" "$LOG_RETENTION_DAYS" "$(format_kb "$kb")"
    return 0
  fi

  find "$log_dir" -type f -mtime +"$LOG_RETENTION_DAYS" -delete 2>/dev/null || true
  printf "[%s] CLEAN_OLD_LOGS %s (>%dd)\n" "$(date '+%Y-%m-%d %H:%M:%S')" "$log_dir" "$LOG_RETENTION_DAYS" >> "$LOG_FILE" 2>/dev/null || true
}

# 显示磁盘总览（使用 $HOME 所在数据卷，避免 macOS APFS 只读系统卷统计偏差）
show_disk_overview() {
  local line total used avail pct
  line=$(df -h "$HOME" | tail -n 1)
  total=$(echo "$line" | awk '{print $2}')
  used=$(echo "$line" | awk '{print $3}')
  avail=$(echo "$line" | awk '{print $4}')
  pct=$(echo "$line" | awk '{print $5}')
  printf "${C_BOLD}当前磁盘空间：${C_RESET}总计 %s ｜ 数据卷已用 %s（%s）｜ ${C_GREEN}可用 %s${C_RESET}\n" "$total" "$used" "$pct" "$avail"
}

# 获取磁盘可用空间（KB）
disk_avail_kb() {
  df -k "$HOME" | tail -n 1 | awk '{print $4+0}'
}

# ==============================================================================
# 定义清理项（使用平行索引数组，完全兼容 macOS Bash 3.2）
# ==============================================================================
ITEM_COUNT=0
ITEM_NAME=()
ITEM_DESC=()
ITEM_LEVEL=()   # safe | trash
ITEM_MODE=()    # paths | old_logs
ITEM_PATHS=()
ITEM_SIZE_KB=()

add_item() {
  local name="$1"
  local desc="$2"
  local level="$3"
  local mode="$4"
  local paths="$5"

  local kb=0
  if [ "$mode" = "old_logs" ]; then
    kb=$(old_logs_size_kb)
  else
    kb=$(paths_total_kb "$paths")
  fi

  ITEM_COUNT=$((ITEM_COUNT + 1))
  ITEM_NAME[$ITEM_COUNT]="$name"
  ITEM_DESC[$ITEM_COUNT]="$desc"
  ITEM_LEVEL[$ITEM_COUNT]="$level"
  ITEM_MODE[$ITEM_COUNT]="$mode"
  ITEM_PATHS[$ITEM_COUNT]="$paths"
  ITEM_SIZE_KB[$ITEM_COUNT]="$kb"
}

scan_all_items() {
  ITEM_COUNT=0

  # 1. 浏览器缓存（只清缓存目录，不碰书签/密码/Cookie）
  add_item \
    "浏览器缓存" \
    "Chrome / Edge / Arc / Brave / Firefox 网页缓存（保留书签与登录态）" \
    "safe" "paths" \
    "$HOME/Library/Caches/Google/Chrome|$HOME/Library/Caches/Microsoft Edge|$HOME/Library/Caches/company.thebrowser.Browser|$HOME/Library/Caches/BraveSoftware/Brave-Browser|$HOME/Library/Caches/Firefox/Profiles"

  # 2. Homebrew 缓存
  add_item \
    "Homebrew 安装包缓存" \
    "已下载的 brew 压缩包缓存，需要时自动重新下载" \
    "safe" "paths" \
    "$HOME/Library/Caches/Homebrew"

  # 3. Node.js 包管理器缓存
  add_item \
    "Node / npm / pnpm / yarn / bun 缓存" \
    "前端/脚本包管理器本地缓存，不删项目里的 node_modules" \
    "safe" "paths" \
    "$HOME/.npm/_cacache|$HOME/Library/Caches/npm|$HOME/Library/Caches/Yarn|$HOME/Library/Caches/pnpm|$HOME/.bun/install/cache|$HOME/Library/Caches/typescript"

  # 4. Python / Go / CocoaPods 缓存
  add_item \
    "Python / Go / CocoaPods 编译与包缓存" \
    "pip / uv / go-build / CocoaPods 本地缓存，删后可自动重建" \
    "safe" "paths" \
    "$HOME/Library/Caches/pip|$HOME/Library/Caches/uv|$HOME/Library/Caches/go-build|$HOME/Library/Caches/CocoaPods"

  # 5. Xcode 编译缓存
  add_item \
    "Xcode 编译缓存 (DerivedData)" \
    "项目临时编译产物与 Xcode 缓存，下次打开工程自动重建" \
    "safe" "paths" \
    "$HOME/Library/Developer/Xcode/DerivedData|$HOME/Library/Caches/com.apple.dt.Xcode"

  # 6. 编辑器、AI 客户端与游戏引擎缓存
  add_item \
    "编辑器 / AI 客户端 / 引擎缓存" \
    "仅清 VS Code / Cursor / Antigravity / Codex / Claude 渲染缓存和 Cocos 日志，保留插件、会话与设置" \
    "safe" "paths" \
    "$HOME/Library/Application Support/Code/Cache|$HOME/Library/Application Support/Code/CachedData|$HOME/Library/Application Support/Code/Code Cache|$HOME/Library/Application Support/Code/GPUCache|$HOME/Library/Application Support/Cursor/Cache|$HOME/Library/Application Support/Cursor/CachedData|$HOME/Library/Application Support/Cursor/Code Cache|$HOME/Library/Application Support/Cursor/GPUCache|$HOME/Library/Application Support/Antigravity/Cache|$HOME/Library/Application Support/Antigravity/Code Cache|$HOME/Library/Application Support/Antigravity/GPUCache|$HOME/Library/Caches/com.google.antigravity|$HOME/Library/Caches/Codex|$HOME/Library/Caches/com.openai.codex|$HOME/Library/Application Support/Codex/Cache|$HOME/Library/Application Support/Codex/Code Cache|$HOME/Library/Application Support/Codex/GPUCache|$HOME/Library/Application Support/Claude/Cache|$HOME/Library/Application Support/Claude/Code Cache|$HOME/Library/Application Support/Claude/GPUCache|$HOME/Library/Caches/JetBrains|$HOME/.CocosCreator/logs|$HOME/Library/Caches/com.unity3d.UnityEditor"

  # 7. Playwright / Electron / 常见工具下载缓存
  add_item \
    "常见开发工具临时缓存" \
    "Electron / Cypress / node-gyp 等构建工具缓存，按需自动重建" \
    "safe" "paths" \
    "$HOME/Library/Caches/electron|$HOME/Library/Caches/Cypress|$HOME/Library/Caches/node-gyp"

  # 8. 过期用户日志（>7天）
  add_item \
    "超过 ${LOG_RETENTION_DAYS} 天的系统与应用日志" \
    "仅清理 ~/Library/Logs 下 ${LOG_RETENTION_DAYS} 天前的旧日志文件" \
    "safe" "old_logs" \
    "$HOME/Library/Logs"

  # 9. 废纸篓（单独项，不纳入 safe 一键清理）
  add_item \
    "废纸篓（需单独勾选）" \
    "清空前请确认废纸篓里没有需要找回的文件" \
    "trash" "paths" \
    "$HOME/.Trash"
}

# 扫描黄灯项（仅展示占用与建议，绝不自动删）
show_yellow_advisories() {
  printf "\n${C_YELLOW}${C_BOLD}【黄灯 · 仅统计提醒（脚本绝不自动删除，请按需手动处理）】${C_RESET}\n"

  local shown=0

  # 微信 / 企业微信 / 飞书 / 钉钉
  local wx_kb qywx_kb feishu_kb ding_kb
  wx_kb=$(paths_total_kb "$HOME/Library/Containers/com.tencent.xinWeChat/Data/Library/Application Support/com.tencent.xinWeChat")
  qywx_kb=$(paths_total_kb "$HOME/Library/Containers/com.tencent.WeWorkMac/Data/Library/Application Support/WXWork")
  feishu_kb=$(paths_total_kb "$HOME/Library/Application Support/LarkShell|$HOME/Library/Application Support/Feishu")
  ding_kb=$(paths_total_kb "$HOME/Library/Application Support/DingTalkMac")

  if [ "$wx_kb" -ge 102400 ]; then
    printf "  • 微信本地数据：${C_YELLOW}%s${C_RESET}  → 建议在微信「设置 → 通用 → 存储空间」清理\n" "$(format_kb "$wx_kb")"
    shown=1
  fi
  if [ "$qywx_kb" -ge 102400 ]; then
    printf "  • 企业微信本地数据：${C_YELLOW}%s${C_RESET}  → 建议在企业微信「设置 → 文档/文件管理 → 存储空间」清理\n" "$(format_kb "$qywx_kb")"
    shown=1
  fi
  if [ "$feishu_kb" -ge 102400 ]; then
    printf "  • 飞书本地数据：${C_YELLOW}%s${C_RESET}  → 建议在飞书「设置 → 通用 → 清理缓存」清理\n" "$(format_kb "$feishu_kb")"
    shown=1
  fi
  if [ "$ding_kb" -ge 102400 ]; then
    printf "  • 钉钉本地数据：${C_YELLOW}%s${C_RESET}  → 建议在钉钉设置中清理缓存\n" "$(format_kb "$ding_kb")"
    shown=1
  fi

  # 下载目录
  local dl_kb
  dl_kb=$(path_size_kb "$HOME/Downloads")
  if [ "$dl_kb" -ge 102400 ]; then
    printf "  • 下载目录 (~/Downloads)：${C_YELLOW}%s${C_RESET}  → 建议手动清理旧安装包/视频/压缩包\n" "$(format_kb "$dl_kb")"
    shown=1
  fi

  # Docker / OrbStack / Colima
  local docker_kb
  docker_kb=$(paths_total_kb "$HOME/Library/Containers/com.docker.docker/Data|$HOME/OrbStack|$HOME/.colima")
  if [ "$docker_kb" -ge 102400 ]; then
    printf "  • 容器虚拟磁盘 (Docker/OrbStack/Colima)：${C_YELLOW}%s${C_RESET}  → 建议按需运行 docker system prune\n" "$(format_kb "$docker_kb")"
    shown=1
  fi

  # Xcode 归档与模拟器
  local sim_kb arch_kb
  sim_kb=$(paths_total_kb "$HOME/Library/Developer/CoreSimulator|$HOME/Library/Developer/Xcode/iOS DeviceSupport")
  arch_kb=$(path_size_kb "$HOME/Library/Developer/Xcode/Archives")
  if [ "$sim_kb" -ge 102400 ]; then
    printf "  • Xcode 模拟器与真机支持包：${C_YELLOW}%s${C_RESET}  → 建议在 Xcode Settings → Components 或 xcrun simctl delete unavailable 清理\n" "$(format_kb "$sim_kb")"
    shown=1
  fi
  if [ "$arch_kb" -ge 102400 ]; then
    printf "  • Xcode 历史打包归档 (Archives)：${C_YELLOW}%s${C_RESET}  → 确认旧包无需保留后再手动删\n" "$(format_kb "$arch_kb")"
    shown=1
  fi

  # 本地 AI 模型与代理数据
  local ai_kb
  ai_kb=$(paths_total_kb "$HOME/.ollama|$HOME/.cache/huggingface|$HOME/.lmstudio|$HOME/.gemini|$HOME/.codex|$HOME/.claude|$HOME/Library/Application Support/Claude|$HOME/Library/Application Support/Claude-3p|$HOME/Library/Application Support/Codex")
  if [ "$ai_kb" -ge 102400 ]; then
    printf "  • AI 工具与本地模型数据：${C_YELLOW}%s${C_RESET}  → 建议检查不用的大模型权重、旧 worktree 或历史会话日志\n" "$(format_kb "$ai_kb")"
    shown=1
  fi

  # iOS 本地备份
  local ios_kb
  ios_kb=$(path_size_kb "$HOME/Library/Application Support/MobileSync/Backup")
  if [ "$ios_kb" -ge 102400 ]; then
    printf "  • iPhone/iPad 本地备份：${C_YELLOW}%s${C_RESET}  → 建议在「系统设置 → 通用 → 储存空间 → iOS 文件」删除旧备份\n" "$(format_kb "$ios_kb")"
    shown=1
  fi

  if [ "$shown" -eq 0 ]; then
    printf "  ${C_DIM}（未发现超过 100 MB 的常见黄灯大户）${C_RESET}\n"
  fi
}

# 打印清理项清单
print_report() {
  local safe_total_kb=0
  local all_total_kb=0

  printf "\n${C_GREEN}${C_BOLD}【绿灯 · 可再生缓存（删后自动重建，可按编号清理）】${C_RESET}\n"
  local i=1
  while [ "$i" -le "$ITEM_COUNT" ]; do
    local sz="${ITEM_SIZE_KB[$i]}"
    all_total_kb=$((all_total_kb + sz))
    if [ "${ITEM_LEVEL[$i]}" = "safe" ]; then
      safe_total_kb=$((safe_total_kb + sz))
      printf "  [%02d] %-10s  %s\n" "$i" "$(format_kb "$sz")" "${ITEM_NAME[$i]}"
      printf "       ${C_DIM}%s${C_RESET}\n" "${ITEM_DESC[$i]}"
    fi
    i=$((i + 1))
  done

  printf "\n${C_CYAN}${C_BOLD}【可选 · 废纸篓（不纳入 safe 一键清理，需手动输入编号）】${C_RESET}\n"
  i=1
  while [ "$i" -le "$ITEM_COUNT" ]; do
    if [ "${ITEM_LEVEL[$i]}" = "trash" ]; then
      printf "  [%02d] %-10s  %s\n" "$i" "$(format_kb "${ITEM_SIZE_KB[$i]}")" "${ITEM_NAME[$i]}"
      printf "       ${C_DIM}%s${C_RESET}\n" "${ITEM_DESC[$i]}"
    fi
    i=$((i + 1))
  done

  printf "\n${C_BOLD}汇总：${C_RESET}绿灯可安全释放约 ${C_GREEN}${C_BOLD}%s${C_RESET}（含废纸篓共约 %s）\n" \
    "$(format_kb "$safe_total_kb")" "$(format_kb "$all_total_kb")"

  show_yellow_advisories
}

# 执行选定编号的清理
execute_selected() {
  local selected_ids="$1"
  local total_est_kb=0

  printf "\n${C_BOLD}即将清理以下项目的缓存内容：${C_RESET}\n"
  for id in $selected_ids; do
    printf "  - [%02d] %s（约 %s）\n" "$id" "${ITEM_NAME[$id]}" "$(format_kb "${ITEM_SIZE_KB[$id]}")"
    total_est_kb=$((total_est_kb + ITEM_SIZE_KB[$id]))
    if [ "${ITEM_MODE[$id]}" = "old_logs" ]; then
      printf "         ${C_DIM}目标：%s 中超过 %d 天的文件${C_RESET}\n" "${ITEM_PATHS[$id]}" "$LOG_RETENTION_DAYS"
    else
      local old_ifs="$IFS"
      IFS='|'
      for p in ${ITEM_PATHS[$id]}; do
        [ -e "$p" ] && printf "         ${C_DIM}目标：%s${C_RESET}\n" "$p"
      done
      IFS="$old_ifs"
    fi
  done

  printf "\n预计释放：${C_GREEN}${C_BOLD}%s${C_RESET}\n" "$(format_kb "$total_est_kb")"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf "${C_CYAN}当前为演练模式（--dry-run），不会真正删除任何文件。${C_RESET}\n"
  fi
  printf "确认执行吗？输入 y 继续，其他任意键取消 [y/N]: "
  local confirm=""
  read -r confirm
  case "$confirm" in
    y|Y|yes|YES)
      ;;
    *)
      printf "${C_YELLOW}已取消清理，未删除任何文件。${C_RESET}\n"
      return 0
      ;;
  esac

  local before_avail_kb after_avail_kb
  before_avail_kb=$(disk_avail_kb)

  printf "\n开始处理...\n"
  for id in $selected_ids; do
    printf "\n▶ [%02d] %s\n" "$id" "${ITEM_NAME[$id]}"
    if [ "${ITEM_MODE[$id]}" = "old_logs" ]; then
      clean_old_logs_safe
    else
      local old_ifs="$IFS"
      IFS='|'
      for p in ${ITEM_PATHS[$id]}; do
        [ -z "$p" ] && continue
        [ -e "$p" ] && clean_path_safe "$p"
      done
      IFS="$old_ifs"
    fi
  done

  after_avail_kb=$(disk_avail_kb)
  local real_freed_kb=$((after_avail_kb - before_avail_kb))
  [ "$real_freed_kb" -lt 0 ] && real_freed_kb=0

  printf "\n${C_GREEN}${C_BOLD}处理完成！${C_RESET}\n"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf "（演练模式未删除任何文件）\n"
  else
    printf "系统盘可用空间净增：${C_GREEN}${C_BOLD}%s${C_RESET}（APFS 快照空间可能需数秒刷新）\n" "$(format_kb "$real_freed_kb")"
    printf "操作日志已记录至：%s\n" "$LOG_FILE"
  fi
  show_disk_overview
}

# ==============================================================================
# 主流程
# ==============================================================================
printf "${C_BOLD}========================================================${C_RESET}\n"
printf "${C_BOLD}  Mac 通用安全清理工具 v%s${C_RESET}" "$VERSION"
if [ "$DRY_RUN" -eq 1 ]; then
  printf "  ${C_CYAN}[演练模式]${C_RESET}"
elif [ "$SCAN_ONLY" -eq 1 ]; then
  printf "  ${C_CYAN}[只读扫描模式]${C_RESET}"
fi
printf "\n${C_BOLD}========================================================${C_RESET}\n"
show_disk_overview
printf "\n正在执行只读扫描，请稍候（不会删除任何文件）...\n"

scan_all_items
print_report

if [ "$SCAN_ONLY" -eq 1 ]; then
  printf "\n${C_DIM}提示：当前为只读扫描模式，未修改任何文件。如需清理请直接双击或无参数运行。${C_RESET}\n"
  exit 0
fi

printf "\n${C_BOLD}请选择操作：${C_RESET}\n"
printf "  • 输入编号（逗号或空格分隔，如 ${C_GREEN}1,2,3${C_RESET}）：仅清理对应项\n"
printf "  • 输入 ${C_GREEN}safe${C_RESET}：一键清理全部【绿灯】可再生缓存（不含废纸篓）\n"
printf "  • 输入 ${C_YELLOW}q${C_RESET}：直接退出，不做任何删除\n"
printf "\n请输入你的选择: "

USER_CHOICE=""
read -r USER_CHOICE

# 去除首尾空白
USER_CHOICE=$(echo "$USER_CHOICE" | awk '{$1=$1; print}')

if [ -z "$USER_CHOICE" ] || [ "$USER_CHOICE" = "q" ] || [ "$USER_CHOICE" = "Q" ]; then
  printf "已退出，未删除任何文件。\n"
  exit 0
fi

SELECTED_IDS=""
if [ "$USER_CHOICE" = "safe" ] || [ "$USER_CHOICE" = "SAFE" ]; then
  i=1
  while [ "$i" -le "$ITEM_COUNT" ]; do
    if [ "${ITEM_LEVEL[$i]}" = "safe" ] && [ "${ITEM_SIZE_KB[$i]}" -gt 0 ]; then
      SELECTED_IDS="$SELECTED_IDS $i"
    fi
    i=$((i + 1))
  done
  if [ -z "$SELECTED_IDS" ]; then
    printf "${C_GREEN}所有绿灯缓存均为空，无需清理。${C_RESET}\n"
    exit 0
  fi
else
  # 将逗号替换为空格并逐个校验编号
  normalized=$(echo "$USER_CHOICE" | tr ',' ' ')
  for token in $normalized; do
    # 去掉前导 0
    num=$(echo "$token" | sed 's/^0*//')
    [ -z "$num" ] && num="0"
    case "$num" in
      ''|*[!0-9]*)
        printf "${C_RED}无效输入：%s（请输入列表中的数字编号、safe 或 q）${C_RESET}\n" "$token"
        exit 1
        ;;
    esac
    if [ "$num" -lt 1 ] || [ "$num" -gt "$ITEM_COUNT" ]; then
      printf "${C_RED}编号超出范围：%s（有效范围 1-%d）${C_RESET}\n" "$token" "$ITEM_COUNT"
      exit 1
    fi
    # 去重
    case " $SELECTED_IDS " in
      *" $num "*) ;;
      *) SELECTED_IDS="$SELECTED_IDS $num" ;;
    esac
  done
fi

execute_selected "$SELECTED_IDS"
