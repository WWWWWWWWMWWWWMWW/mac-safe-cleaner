#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Mac 通用安全清理工具 v3.3 - 本地可视化服务后端（零外部依赖）
安全边界：
  1. 仅监听本机 127.0.0.1 随机端口，不对外网暴露
  2. 所有 API 请求强制校验一次性随机 Token（防止跨站请求）
  3. 缓存清理接口只接受服务端预定义白名单 ID，绝不接受前端传入任意删除路径
  4. 大文件/收集篮接口仅支持“移入 macOS 废纸篓”（可撤销），绝不做不可逆 rm，且严禁触碰代码仓库/系统目录
"""

import concurrent.futures
import http.server
import json
import os
import re
import secrets
import shutil
import socketserver
import subprocess
import sys
import threading
import time
import urllib.parse
import webbrowser
from datetime import datetime
from pathlib import Path

VERSION = "3.3.0"
HOME = str(Path.home().resolve())
LOG_FILE = os.path.join(HOME, ".safe-clean.log")
LOG_RETENTION_DAYS = 7
APP_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(APP_DIR)
ASSETS_DIR = os.path.join(APP_DIR, "assets")
# 允许通过 /assets/ 访问的静态资源白名单与对应 MIME 类型（防路径穿越）
ALLOWED_ASSETS = {
    "goose_brand.png": "image/png",
    "goose_report.png": "image/png",
    "goose68.skel": "application/octet-stream",
    "goose68.atlas": "text/plain; charset=utf-8",
    "goose68.png": "image/png",
    "spine-webgl.js": "application/javascript; charset=utf-8",
}
INDEX_HTML_PATH = os.path.join(APP_DIR, "index.html")
# 支持原地热重启时通过环境变量复用同一次会话令牌（避免命令行暴露 token）
SESSION_TOKEN = os.environ.get("SAFECLEAN_SESSION_TOKEN") or secrets.token_urlsafe(24)
# 本次服务进程唯一启动标识（用于热重启后前端精确确认新进程已接管端口）
BOOT_ID = secrets.token_hex(6)
# 记录当前运行中的 HTTP 服务端口与自动重启标志
CURRENT_SERVER_PORT = 0
RESTART_REQUESTED = False
UPDATE_LOCK = threading.Lock()

# 本次会话移入废纸篓的可反悔记录（支持一键放回原处）
TRASH_RECORDS = []
# 本次会话用户手动指定的额外 Git 仓库扫描根目录（支持深层目录或外接硬盘）
CUSTOM_LFS_ROOTS = []
# 本次会话自动/手动扫描合法发现的 Git LFS 仓库集合（支持通过桌面软链接定位到外接盘仓库）
DISCOVERED_LFS_REPOS = set()

# 绝对禁止直接删除的顶层目录（允许删其内部具体子项，但绝不允许删这些目录本身）
PROTECTED_EXACT = {
    "/",
    "/Applications",
    "/System",
    "/Library",
    HOME,
    os.path.join(HOME, "Desktop"),
    os.path.join(HOME, "Documents"),
    os.path.join(HOME, "Downloads"),
    os.path.join(HOME, "Movies"),
    os.path.join(HOME, "Music"),
    os.path.join(HOME, "Pictures"),
    os.path.join(HOME, "Library"),
    os.path.join(HOME, "Library", "Caches"),
    os.path.join(HOME, "Library", "Application Support"),
    os.path.join(HOME, "Library", "Containers"),
    os.path.join(HOME, "Library", "Preferences"),
    os.path.join(HOME, "Library", "Keychains"),
    os.path.join(HOME, ".ssh"),
    os.path.join(HOME, ".Trash"),
}
PROTECTED_PREFIXES = (
    os.path.join(HOME, "Desktop"),
    os.path.join(HOME, "Documents"),
    os.path.join(HOME, "Downloads"),
    os.path.join(HOME, "Movies"),
    os.path.join(HOME, "Music"),
    os.path.join(HOME, "Pictures"),
    os.path.join(HOME, ".ssh"),
    os.path.join(HOME, "Library", "Keychains"),
)
# 常见英文目录的中文人话标签（帮助非技术同事看懂旭日图）
FRIENDLY_DIR_MAP = {
    "LarkShell": ("飞书核心数据", True),
    "Feishu": ("飞书本地数据", True),
    "com.tencent.xinWeChat": ("微信聊天与文件数据", True),
    "WXWork": ("企业微信数据", True),
    "DingTalkMac": ("钉钉本地数据", True),
    "Google": ("Chrome 浏览器数据", True),
    "Chrome": ("Chrome 浏览器缓存", False),
    "Adobe": ("Adobe / PS 软件数据", True),
    "Cocos": ("Cocos 游戏引擎", True),
    "Claude": ("Claude AI 客户端数据", True),
    "Claude-3p": ("Claude 历史客户端数据", True),
    "Codex": ("Codex AI 工具数据", True),
    "CodexPromptAssistant": ("Codex 助手数据", True),
    "Antigravity": ("Antigravity 编辑器数据", True),
    "Cursor": ("Cursor 编辑器数据", True),
    "Code": ("VS Code 编辑器数据", True),
    "Steam": ("Steam 游戏数据", True),
    "com.netease.mumu.nemux": ("MuMu 模拟器数据", True),
    "MobileSync": ("iPhone / iPad 本地备份", True),
    "Downloads": ("下载目录", False),
    "Desktop": ("桌面", False),
    "Documents": ("文稿", False),
    "Movies": ("影片与录屏", False),
    "Pictures": ("照片图库", True),
    "Music": ("音乐媒体库", True),
    "Library": ("系统资源库（软件数据区）", True),
    "Caches": ("软件缓存目录", False),
    "Application Support": ("软件核心数据区（慎删）", True),
    "Containers": ("沙盒软件数据（微信等）", True),
}

# 省心模式允许删除的日常用户目录（绝不允许普通同事在 Library 里删目录）
SIMPLE_MODE_ALLOWED_ROOTS = (
    os.path.join(HOME, "Downloads"),
    os.path.join(HOME, "Desktop"),
    os.path.join(HOME, "Movies"),
    os.path.join(HOME, "Documents"),
    os.path.join(HOME, "Pictures"),
)


def p(*parts: str) -> str:
    """拼接基于用户主目录的绝对路径。"""
    return os.path.join(HOME, *parts)


# 白名单可清理项定义（按具体软件/工具细分 subId，后端锁死白名单，前端可逐个软件勾选）
GREEN_DEFINITIONS = [
    {
        "id": "browsers",
        "name": "浏览器网页缓存",
        "desc": "只清网页图片与临时文件，保留书签、密码与登录状态",
        "level": "safe",
        "watchApps": ["Google Chrome", "Microsoft Edge", "Arc", "Brave Browser", "firefox", "Safari"],
        "subItems": [
            {
                "id": "browser_chrome",
                "name": "Chrome 网页图片缓存",
                "desc": "只清临时网页图片与脚本，保留书签、密码和账号登录",
                "mode": "paths",
                "paths": [p("Library", "Caches", "Google", "Chrome")],
            },
            {
                "id": "browser_safari",
                "name": "Safari 网页缓存",
                "desc": "只清 Safari 网页临时缓存，保留书签、历史与钥匙串密码",
                "mode": "paths",
                "paths": [p("Library", "Caches", "com.apple.Safari")],
            },
            {
                "id": "browser_edge",
                "name": "Edge 网页图片缓存",
                "desc": "只清临时网页缓存，保留书签、密码和账号登录",
                "mode": "paths",
                "paths": [p("Library", "Caches", "Microsoft Edge")],
            },
            {
                "id": "browser_arc",
                "name": "Arc 浏览器缓存",
                "desc": "只清网页临时缓存，保留空间标签与登录状态",
                "mode": "paths",
                "paths": [p("Library", "Caches", "company.thebrowser.Browser")],
            },
            {
                "id": "browser_brave",
                "name": "Brave 浏览器缓存",
                "desc": "只清网页临时缓存，保留书签与登录状态",
                "mode": "paths",
                "paths": [p("Library", "Caches", "BraveSoftware", "Brave-Browser")],
            },
            {
                "id": "browser_firefox",
                "name": "Firefox 浏览器缓存",
                "desc": "只清网页临时缓存，保留书签与登录状态",
                "mode": "paths",
                "paths": [p("Library", "Caches", "Firefox", "Profiles")],
            },
        ],
    },
    {
        "id": "editors_ai",
        "name": "编辑器与 AI 客户端缓存",
        "desc": "只清界面渲染与更新缓存，保留插件、账号和所有聊天/代码记录",
        "level": "safe",
        "watchApps": ["Code", "Cursor", "Antigravity", "Claude", "Codex", "CocosCreator"],
        "subItems": [
            {
                "id": "app_codex",
                "name": "Codex 客户端缓存",
                "desc": "清理界面渲染与历史更新缓存，保留账号配置与会话记录",
                "mode": "paths",
                "paths": [
                    p("Library", "Caches", "Codex"),
                    p("Library", "Caches", "com.openai.codex"),
                    p("Library", "Application Support", "Codex", "Cache"),
                    p("Library", "Application Support", "Codex", "Code Cache"),
                    p("Library", "Application Support", "Codex", "GPUCache"),
                    p("Library", "Application Support", "Codex", "DawnGraphiteCache"),
                    p("Library", "Application Support", "Codex", "DawnWebGPUCache"),
                    p("Library", "Application Support", "Codex", "Crashpad"),
                ],
            },
            {
                "id": "app_antigravity",
                "name": "Antigravity 编辑器缓存",
                "desc": "清理界面渲染与临时缓存，保留插件、设置和对话记录",
                "mode": "paths",
                "paths": [
                    p("Library", "Caches", "com.google.antigravity"),
                    p("Library", "Application Support", "Antigravity", "Cache"),
                    p("Library", "Application Support", "Antigravity", "Code Cache"),
                    p("Library", "Application Support", "Antigravity", "GPUCache"),
                    p("Library", "Application Support", "Antigravity", "DawnGraphiteCache"),
                    p("Library", "Application Support", "Antigravity", "DawnWebGPUCache"),
                    p("Library", "Application Support", "Antigravity", "Crashpad"),
                ],
            },
            {
                "id": "app_claude",
                "name": "Claude 客户端渲染缓存",
                "desc": "只清界面缓存，保留账号和所有对话记录",
                "mode": "paths",
                "paths": [
                    p("Library", "Application Support", "Claude", "Cache"),
                    p("Library", "Application Support", "Claude", "Code Cache"),
                    p("Library", "Application Support", "Claude", "GPUCache"),
                    p("Library", "Application Support", "Claude", "DawnGraphiteCache"),
                    p("Library", "Application Support", "Claude", "DawnWebGPUCache"),
                    p("Library", "Application Support", "Claude", "Crashpad"),
                ],
            },
            {
                "id": "app_cursor",
                "name": "Cursor 编辑器缓存",
                "desc": "只清界面与代码索引缓存，保留插件、登录态和项目文件",
                "mode": "paths",
                "paths": [
                    p("Library", "Application Support", "Cursor", "Cache"),
                    p("Library", "Application Support", "Cursor", "CachedData"),
                    p("Library", "Application Support", "Cursor", "Code Cache"),
                    p("Library", "Application Support", "Cursor", "GPUCache"),
                    p("Library", "Application Support", "Cursor", "DawnGraphiteCache"),
                    p("Library", "Application Support", "Cursor", "DawnWebGPUCache"),
                    p("Library", "Application Support", "Cursor", "Crashpad"),
                ],
            },
            {
                "id": "app_vscode",
                "name": "VS Code 编辑器缓存",
                "desc": "只清界面渲染缓存，保留插件、设置和打开记录",
                "mode": "paths",
                "paths": [
                    p("Library", "Application Support", "Code", "Cache"),
                    p("Library", "Application Support", "Code", "CachedData"),
                    p("Library", "Application Support", "Code", "Code Cache"),
                    p("Library", "Application Support", "Code", "GPUCache"),
                    p("Library", "Application Support", "Code", "DawnGraphiteCache"),
                    p("Library", "Application Support", "Code", "DawnWebGPUCache"),
                    p("Library", "Application Support", "Code", "Crashpad"),
                ],
            },
            {
                "id": "app_jetbrains",
                "name": "JetBrains IDE 索引缓存",
                "desc": "清理 IDEA / WebStorm / PyCharm 旧缓存，下次打开项目自动重建索引",
                "mode": "paths",
                "paths": [p("Library", "Caches", "JetBrains")],
            },
            {
                "id": "app_cocos",
                "name": "Cocos Creator 运行日志与缓存",
                "desc": "只清引擎历史日志与临时缓存，不影响任何游戏工程与插件",
                "mode": "paths",
                "paths": [
                    p(".CocosCreator", "logs"),
                    p(".CocosDashboard", "logs"),
                    p("Library", "Caches", "CocosCreator"),
                ],
            },
            {
                "id": "app_unity",
                "name": "Unity 编辑器缓存",
                "desc": "只清临时缓存，不影响项目资源",
                "mode": "paths",
                "paths": [p("Library", "Caches", "com.unity3d.UnityEditor")],
            },
        ],
    },
    {
        "id": "node",
        "name": "前端工具下载缓存",
        "desc": "安装依赖后残留的压缩包缓存，绝不删除任何项目里的代码和 node_modules",
        "level": "safe",
        "watchApps": [],
        "subItems": [
            {
                "id": "pkg_npm",
                "name": "npm 依赖安装包缓存",
                "desc": "以往安装工具留下的下载压缩包，不影响已有项目运行",
                "mode": "paths",
                "paths": [p(".npm", "_cacache"), p("Library", "Caches", "npm")],
            },
            {
                "id": "pkg_pnpm",
                "name": "pnpm 临时下载缓存",
                "desc": "只清 pnpm 元数据缓存，不碰 pnpm store 硬链接仓库",
                "mode": "paths",
                "paths": [p("Library", "Caches", "pnpm")],
            },
            {
                "id": "pkg_yarn",
                "name": "Yarn 依赖包缓存",
                "desc": "Yarn 下载缓存，不影响已有项目",
                "mode": "paths",
                "paths": [p("Library", "Caches", "Yarn")],
            },
            {
                "id": "pkg_bun_ts",
                "name": "Bun / TypeScript 临时缓存",
                "desc": "脚本工具与类型提示缓存，删后自动重建",
                "mode": "paths",
                "paths": [p(".bun", "install", "cache"), p("Library", "Caches", "typescript")],
            },
        ],
    },
    {
        "id": "lang_build",
        "name": "开发编译与安装缓存",
        "desc": "编译中间产物和语言包下载缓存，删后下次编译自动重建",
        "level": "safe",
        "watchApps": [],
        "subItems": [
            {
                "id": "build_go",
                "name": "Go 语言编译临时缓存",
                "desc": "服务端编译产生的中间产物，删后下次编译自动重新生成",
                "mode": "paths",
                "paths": [p("Library", "Caches", "go-build")],
            },
            {
                "id": "build_python",
                "name": "Python (pip / uv) 下载缓存",
                "desc": "Python 安装包残留缓存，不影响已装好的脚本工具",
                "mode": "paths",
                "paths": [p("Library", "Caches", "pip"), p("Library", "Caches", "uv")],
            },
            {
                "id": "build_cocoapods",
                "name": "CocoaPods 依赖缓存",
                "desc": "iOS 第三方库下载缓存，按需自动重新拉取",
                "mode": "paths",
                "paths": [p("Library", "Caches", "CocoaPods")],
            },
        ],
    },
    {
        "id": "homebrew",
        "name": "Homebrew 软件安装残留包",
        "desc": "用 brew 装完软件后留下的旧安装压缩包，不影响已装软件",
        "level": "safe",
        "watchApps": [],
        "subItems": [
            {
                "id": "pkg_homebrew",
                "name": "Homebrew 旧安装压缩包",
                "desc": "装完软件后遗留的压缩包缓存，删后不影响任何已装软件",
                "mode": "paths",
                "paths": [p("Library", "Caches", "Homebrew")],
            },
        ],
    },
    {
        "id": "xcode",
        "name": "Xcode 临时编译产物",
        "desc": "打包与编译时产生的临时文件，下次打开工程自动重建",
        "level": "safe",
        "watchApps": ["Xcode"],
        "subItems": [
            {
                "id": "xcode_derived",
                "name": "Xcode DerivedData 编译缓存",
                "desc": "临时编译产物，删后下次打开工程自动重建",
                "mode": "paths",
                "paths": [p("Library", "Developer", "Xcode", "DerivedData"), p("Library", "Caches", "com.apple.dt.Xcode")],
            },
        ],
    },
    {
        "id": "devtools",
        "name": "自动化与测试工具缓存",
        "desc": "Playwright / Electron / Cypress 等工具缓存，按需自动重建",
        "level": "safe",
        "watchApps": [],
        "subItems": [
            {
                "id": "dev_playwright_electron",
                "name": "Electron / Cypress / node-gyp 缓存",
                "desc": "构建工具临时下载缓存（保留 Playwright 浏览器内核避免影响自动化）",
                "mode": "paths",
                "paths": [
                    p("Library", "Caches", "electron"),
                    p("Library", "Caches", "Cypress"),
                    p("Library", "Caches", "node-gyp"),
                ],
            },
        ],
    },
    {
        "id": "old_logs",
        "name": f"超过 {LOG_RETENTION_DAYS} 天的旧日志",
        "desc": f"只清理 {LOG_RETENTION_DAYS} 天前的历史运行日志，保留最近 {LOG_RETENTION_DAYS} 天记录",
        "level": "safe",
        "watchApps": [],
        "subItems": [
            {
                "id": "sys_old_logs",
                "name": f"超过 {LOG_RETENTION_DAYS} 天的系统与应用旧日志",
                "desc": f"只删 ~/Library/Logs 下 {LOG_RETENTION_DAYS} 天前的旧日志文件，不影响排障",
                "mode": "old_logs",
                "paths": [p("Library", "Logs")],
            },
        ],
    },
    {
        "id": "trash",
        "name": "废纸篓（需单独勾选）",
        "desc": "清空前请确认废纸篓内没有需要找回的文件（不包含在「一键安全清理」中）",
        "level": "trash",
        "watchApps": [],
        "subItems": [
            {
                "id": "user_trash",
                "name": "废纸篓中的文件",
                "desc": "清空后将彻底释放废纸篓占用的磁盘空间",
                "mode": "paths",
                "paths": [p(".Trash")],
            },
        ],
    },
]

# 允许通过 open -a 安全拉起的白名单办公/聊天应用名（防止命令注入）
ALLOWED_OPEN_APPS = {
    "feishu": ["Lark", "Feishu"],
    "wechat": ["WeChat"],
    "wecom": ["企业微信", "WeCom"],
    "dingtalk": ["DingTalk"],
}

# 黄灯提醒项（仅统计大小并支持在应用内透视或拉起对应 App 清理，后端绝不提供自动删除）
YELLOW_DEFINITIONS = [
    {
        "id": "feishu",
        "name": "飞书本地数据与缓存",
        "tip": "飞书聊天和图片都在云端（不像微信只存本地），点「设置 → 通用 → 清理缓存」重登后，历史图片翻到时会自动从云端重新加载，不会丢图",
        "actionType": "open_app",
        "actionLabel": "打开飞书清理",
        "appKey": "feishu",
        "revealPath": p("Library", "Application Support", "LarkShell"),
        "paths": [
            p("Library", "Application Support", "LarkShell"),
            p("Library", "Application Support", "Feishu"),
            p("Library", "Caches", "LarkShell"),
            p("Library", "Caches", "Feishu"),
            p("Library", "Caches", "com.electron.lark"),
        ],
    },
    {
        "id": "wechat",
        "name": "微信本地数据",
        "tip": "打开微信 → 设置 → 通用 → 存储空间管理（可按群聊清理，不丢重要聊天）",
        "actionType": "open_app",
        "actionLabel": "打开微信清理",
        "appKey": "wechat",
        "revealPath": p("Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents", "xwechat_files"),
        "paths": [
            # 微信 4.0 新版聊天与文件主目录
            p("Library", "Containers", "com.tencent.xinWeChat", "Data", "Documents", "xwechat_files"),
            # 微信 3.x 历史版本聊天与文件目录
            p("Library", "Containers", "com.tencent.xinWeChat", "Data", "Library", "Application Support", "com.tencent.xinWeChat"),
        ],
    },
    {
        "id": "wecom",
        "name": "企业微信本地数据",
        "tip": "打开企业微信 → 设置 → 文档/文件管理 → 存储空间",
        "actionType": "open_app",
        "actionLabel": "打开企业微信清理",
        "appKey": "wecom",
        "revealPath": p("Library", "Containers", "com.tencent.WeWorkMac", "Data", "Library", "Application Support", "WXWork"),
        "paths": [
            p("Library", "Containers", "com.tencent.WeWorkMac", "Data", "Library", "Application Support", "WXWork"),
            p("Library", "Containers", "com.tencent.WeWorkMac", "Data", "Library", "Caches"),
        ],
    },
    {
        "id": "downloads",
        "name": "下载目录 (~/Downloads)",
        "tip": "在工具内用旭日图按体积查看下载目录，轻松挑出占空间的旧文件夹和安装包",
        "actionType": "drill",
        "actionLabel": "在应用内透视查看",
        "revealPath": p("Downloads"),
        "paths": [p("Downloads")],
    },
    {
        "id": "ai_data",
        "name": "AI 工具与本地模型数据",
        "tip": "在工具内用旭日图拆开查看，检查旧 worktree、旧客户端或废弃本地模型",
        "actionType": "drill",
        "actionLabel": "在应用内透视查看",
        "revealPath": p(".codex"),
        "paths": [
            p(".ollama"),
            p("Library", "Caches", "ollama"),
            p(".cache", "huggingface"),
            p("Library", "Caches", "ms-playwright"),
            p(".lmstudio"),
            p(".gemini"),
            p(".codex"),
            p(".claude"),
            p(".cursor"),
            p(".antigravity"),
            p(".windsurf"),
            p("Library", "Application Support", "Claude"),
            p("Library", "Application Support", "Claude-3p"),
            p("Library", "Application Support", "Codex"),
            p("Library", "Application Support", "CodexPromptAssistant"),
        ],
    },
    {
        "id": "docker",
        "name": "容器虚拟磁盘 (Docker / OrbStack / Colima)",
        "tip": "建议按需在终端执行 docker system prune 释放无用镜像",
        "actionType": "drill",
        "actionLabel": "在应用内透视查看",
        "revealPath": p("Library", "Containers", "com.docker.docker", "Data"),
        "paths": [
            p("Library", "Containers", "com.docker.docker", "Data"),
            p("OrbStack"),
            p(".colima"),
        ],
    },
    {
        "id": "xcode_sim",
        "name": "Xcode 模拟器 / 真机支持包 / 归档",
        "tip": "建议在 Xcode Settings → Components 或执行 xcrun simctl delete unavailable 清理",
        "actionType": "drill",
        "actionLabel": "在应用内透视查看",
        "revealPath": p("Library", "Developer"),
        "paths": [
            p("Library", "Developer", "CoreSimulator"),
            p("Library", "Developer", "Xcode", "iOS DeviceSupport"),
            p("Library", "Developer", "Xcode", "Archives"),
        ],
    },
    {
        "id": "ios_backup",
        "name": "iPhone / iPad 本地备份",
        "tip": "建议在「系统设置 → 通用 → 储存空间 → iOS 文件」中删除旧备份",
        "actionType": "drill",
        "actionLabel": "在应用内透视查看",
        "revealPath": p("Library", "Application Support", "MobileSync", "Backup"),
        "paths": [p("Library", "Application Support", "MobileSync", "Backup")],
    },
]


def is_safe_target_path(target_path: str) -> bool:
    """严格校验路径是否允许执行白名单缓存清理，阻断任何受保护路径。"""
    if not target_path:
        return False
    norm = os.path.realpath(target_path) if os.path.exists(target_path) else os.path.abspath(target_path)
    if norm in PROTECTED_EXACT:
        return False
    for prefix in PROTECTED_PREFIXES:
        if norm == prefix or norm.startswith(prefix + os.sep):
            return False
    return norm.startswith(HOME + os.sep)


# 页面直删绝对禁止触碰的敏感前缀
DELETE_FORBIDDEN_PREFIXES = (
    os.path.join(HOME, ".ssh"),
    os.path.join(HOME, "Library", "Keychains"),
)


def is_safe_user_delete_target(target_path: str, advanced: bool = False) -> bool:
    """校验页面手动选中删除的目标是否安全。
    - 省心模式 (advanced=False)：仅允许删除下载/桌面/影片/文稿内的具体子项，严禁触碰 ~/Library。
    - 高级模式 (advanced=True)：允许删除 $HOME 下除顶层根目录与钥匙串/SSH 外的具体子项。
    """
    if not target_path or not os.path.exists(target_path):
        return False
    real = os.path.realpath(target_path)
    if real in PROTECTED_EXACT:
        return False
    # 严禁删除系统照片图库包及其内部任意文件
    if ".photoslibrary" in real.lower().split(os.sep):
        return False
    for prefix in DELETE_FORBIDDEN_PREFIXES:
        if real == prefix or real.startswith(prefix + os.sep):
            return False
    if not real.startswith(HOME + os.sep):
        return False
    if not advanced:
        for root in SIMPLE_MODE_ALLOWED_ROOTS:
            real_root = os.path.realpath(root) if os.path.exists(root) else root
            if real.startswith(real_root + os.sep):
                return True
        return False
    return True


def has_git_repo(target_path: str) -> bool:
    """检查目标目录是否是 Git 仓库（用于前端醒目预警，防止误删代码）。"""
    return os.path.isdir(target_path) and os.path.exists(os.path.join(target_path, ".git"))


def get_friendly_info(name: str, full_path: str) -> tuple:
    """返回目录的中文人话标签及是否属于核心软件数据。"""
    if name in FRIENDLY_DIR_MAP:
        return FRIENDLY_DIR_MAP[name]
    if f"{os.sep}Library{os.sep}Application Support{os.sep}" in full_path or f"{os.sep}Library{os.sep}Containers{os.sep}" in full_path:
        return ("软件数据目录（建议在软件内清理）", True)
    return ("", False)


def get_running_process_names() -> set:
    """获取当前运行中的进程基础名集合，用于清理前轻提示。"""
    try:
        out = subprocess.check_output(["ps", "-axo", "comm="], stderr=subprocess.DEVNULL, timeout=5)
        names = set()
        for line in out.decode("utf-8", errors="ignore").splitlines():
            base = os.path.basename(line.strip())
            if base:
                names.add(base)
        return names
    except Exception:
        return set()


def get_local_snapshots() -> list:
    """只读检测 APFS 本地 Time Machine 快照（解释“删完文件空间不涨”）。"""
    try:
        out = subprocess.check_output(
            ["tmutil", "listlocalsnapshots", "/"],
            stderr=subprocess.DEVNULL,
            timeout=5,
        ).decode("utf-8", errors="ignore")
        snaps = []
        for ln in out.splitlines():
            ln = ln.strip()
            if ln.startswith("com.apple.TimeMachine.") or ln.startswith("com.apple.os.update"):
                snaps.append(ln)
        return snaps
    except Exception:
        return []


def dir_size_bytes(target_path: str) -> int:
    """使用系统 du -sk 统计目录或文件字节数（兼顾性能与 APFS 实际占用）。"""
    if not os.path.exists(target_path):
        return 0
    try:
        out = subprocess.check_output(
            ["du", "-sk", target_path],
            stderr=subprocess.DEVNULL,
            timeout=25,
        )
        kb = int(out.decode("utf-8", errors="ignore").split()[0])
        return max(0, kb * 1024)
    except Exception:
        return 0


def old_logs_size_bytes(log_dir: str) -> int:
    """统计超过保留天数的旧日志总字节数。"""
    if not os.path.isdir(log_dir):
        return 0
    cutoff = time.time() - LOG_RETENTION_DAYS * 86400
    total = 0
    for root, _, files in os.walk(log_dir):
        for name in files:
            fp = os.path.join(root, name)
            try:
                st = os.lstat(fp)
                if st.st_mtime < cutoff:
                    total += st.st_size
            except OSError:
                continue
    return total


def get_disk_overview() -> dict:
    """获取 $HOME 所在 APFS 数据卷真实容量及 SSD 15% 健康水位。"""
    try:
        out = subprocess.check_output(["df", "-k", HOME], stderr=subprocess.DEVNULL).decode("utf-8")
        lines = [ln for ln in out.strip().splitlines() if ln.strip()]
        parts = lines[-1].split()
        total_bytes = int(parts[1]) * 1024
        used_bytes = int(parts[2]) * 1024
        avail_bytes = int(parts[3]) * 1024
        pct_str = parts[4].rstrip("%")
        used_pct = int(pct_str) if pct_str.isdigit() else round(used_bytes * 100 / max(1, total_bytes))
    except Exception:
        usage = shutil.disk_usage(HOME)
        total_bytes, used_bytes, avail_bytes = usage.total, usage.used, usage.free
        used_pct = round(usage.used * 100 / max(1, usage.total))

    free_pct = round(avail_bytes * 100 / max(1, total_bytes), 1)
    if free_pct >= 15.0:
        health_level = "healthy"
        health_text = f"可用率 {free_pct}%（高于 15% 建议水位，SSD 性能健康）"
    elif free_pct >= 10.0:
        health_level = "warning"
        health_text = f"可用率 {free_pct}%（低于 15% 黄金水位，建议尽快清理腾出空间）"
    else:
        health_level = "critical"
        health_text = f"可用率仅 {free_pct}%（低于 10% 红线，macOS 交换内存可能明显卡顿）"

    return {
        "totalBytes": total_bytes,
        "usedBytes": used_bytes,
        "availBytes": avail_bytes,
        "usedPercent": used_pct,
        "freePercent": free_pct,
        "healthLevel": health_level,
        "healthText": health_text,
    }


def scan_green_item(defn: dict, running_procs: set) -> dict:
    """扫描单个绿灯大类及其下每个具体软件子项的占用。"""
    sub_results = []
    all_details = []
    total = 0

    for sub in defn.get("subItems", []):
        sub_details = []
        sub_total = 0
        if sub["mode"] == "old_logs":
            log_dir = sub["paths"][0]
            sz = old_logs_size_bytes(log_dir)
            sub_total = sz
            if os.path.exists(log_dir) and sz > 0:
                sub_details.append({"path": log_dir, "sizeBytes": sz, "note": f"仅 {LOG_RETENTION_DAYS} 天前文件"})
        else:
            for fp in sub["paths"]:
                if os.path.exists(fp):
                    sz = dir_size_bytes(fp)
                    sub_total += sz
                    if sz > 0:
                        sub_details.append({"path": fp, "sizeBytes": sz})
        sub_details.sort(key=lambda x: x["sizeBytes"], reverse=True)
        total += sub_total
        all_details.extend(sub_details)
        sub_results.append({
            "id": sub["id"],
            "parentId": defn["id"],
            "name": sub["name"],
            "desc": sub["desc"],
            "level": defn["level"],
            "sizeBytes": sub_total,
            "details": sub_details,
        })

    sub_results.sort(key=lambda x: x["sizeBytes"], reverse=True)
    all_details.sort(key=lambda x: x["sizeBytes"], reverse=True)
    active_apps = [app for app in defn.get("watchApps", []) if app in running_procs]
    return {
        "id": defn["id"],
        "name": defn["name"],
        "desc": defn["desc"],
        "level": defn["level"],
        "runningApps": active_apps,
        "sizeBytes": total,
        "subItems": sub_results,
        "details": all_details,
    }


def scan_yellow_item(defn: dict) -> dict:
    """扫描单个黄灯提醒项（只读）。"""
    details = []
    total = 0
    existing_reveal = ""
    for fp in defn["paths"]:
        if os.path.exists(fp):
            if not existing_reveal:
                existing_reveal = fp
            sz = dir_size_bytes(fp)
            total += sz
            details.append({"path": fp, "sizeBytes": sz})
    reveal = defn["revealPath"] if os.path.exists(defn["revealPath"]) else existing_reveal
    details.sort(key=lambda x: x["sizeBytes"], reverse=True)
    return {
        "id": defn["id"],
        "name": defn["name"],
        "tip": defn["tip"],
        "actionType": defn.get("actionType", "drill"),
        "actionLabel": defn.get("actionLabel", "在应用内透视查看"),
        "appKey": defn.get("appKey", ""),
        "revealPath": reveal,
        "sizeBytes": total,
        "details": details,
    }


def check_macos_permissions() -> list:
    """检测常见用户目录是否因 macOS TCC 隐私权限被拦截，避免静默返回 0 B 误导用户。"""
    checks = [
        ("桌面 (Desktop)", p("Desktop")),
        ("下载 (Downloads)", p("Downloads")),
        ("文稿 (Documents)", p("Documents")),
        ("废纸篓 (.Trash)", p(".Trash")),
        ("沙盒软件区 (微信等)", p("Library", "Containers")),
    ]
    blocked = []
    for label, target in checks:
        if not os.path.exists(target):
            continue
        try:
            with os.scandir(target) as it:
                next(it, None)
        except PermissionError:
            blocked.append({"label": label, "path": target})
        except OSError:
            continue
    return blocked


def list_external_volumes() -> list:
    """只读列出当前已挂载的外接硬盘/分区（自动排除指向根卷 / 的系统快捷链接）。"""
    vols_root = "/Volumes"
    if not os.path.isdir(vols_root):
        return []
    volumes = []
    try:
        with os.scandir(vols_root) as it:
            for entry in it:
                if entry.name.startswith(".") or entry.is_symlink():
                    continue
                try:
                    if not entry.is_dir(follow_symlinks=False):
                        continue
                    real = os.path.realpath(entry.path)
                    if real == "/":
                        continue
                    volumes.append({"name": entry.name, "path": real})
                except OSError:
                    continue
    except OSError:
        return []
    volumes.sort(key=lambda x: x["name"].lower())
    return volumes


def run_full_scan() -> dict:
    """并发扫描磁盘、APFS 快照、权限状态、运行中进程、绿灯缓存与黄灯大户。"""
    t0 = time.time()
    disk = get_disk_overview()
    running_procs = get_running_process_names()
    snapshots = get_local_snapshots()
    perm_warnings = check_macos_permissions()
    external_volumes = list_external_volumes()

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        green_futures = [pool.submit(scan_green_item, d, running_procs) for d in GREEN_DEFINITIONS]
        yellow_futures = [pool.submit(scan_yellow_item, d) for d in YELLOW_DEFINITIONS]
        green_items = [f.result() for f in green_futures]
        yellow_items = [f.result() for f in yellow_futures]

    yellow_items = [y for y in yellow_items if y["sizeBytes"] >= 50 * 1024 * 1024]
    yellow_items.sort(key=lambda x: x["sizeBytes"], reverse=True)

    safe_total = sum(i["sizeBytes"] for i in green_items if i["level"] == "safe")
    trash_total = sum(i["sizeBytes"] for i in green_items if i["level"] == "trash")
    yellow_total = sum(i["sizeBytes"] for i in yellow_items)

    return {
        "version": VERSION,
        "scannedAt": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "durationSec": round(time.time() - t0, 2),
        "home": HOME,
        "disk": disk,
        "permissionWarnings": perm_warnings,
        "externalVolumes": external_volumes,
        "apfsSnapshots": {
            "count": len(snapshots),
            "names": snapshots[:10],
        },
        "summary": {
            "safeBytes": safe_total,
            "trashBytes": trash_total,
            "yellowBytes": yellow_total,
        },
        "greenItems": green_items,
        "yellowItems": yellow_items,
    }


def is_allowed_drill_path(real: str) -> bool:
    """校验只读旭日图/Finder 透视允许访问的路径范围（主目录、应用程序与外接卷）。"""
    return (
        real == HOME
        or real.startswith(HOME + os.sep)
        or real == "/Applications"
        or real.startswith("/Applications/")
        or real == "/Volumes"
        or real.startswith("/Volumes/")
    )


def drill_directory(target_dir: str) -> dict:
    """只读钻取查看指定目录下一级最大的前 16 个子项（供旭日图与列表渲染）。"""
    if not target_dir:
        target_dir = HOME
    real = os.path.realpath(os.path.expanduser(target_dir))
    if not is_allowed_drill_path(real) or not os.path.isdir(real):
        return {"error": "路径不在可查看范围或目录不存在", "path": real, "entries": []}

    children = []
    try:
        with os.scandir(real) as it:
            for entry in it:
                if entry.is_symlink():
                    # /Volumes 下的系统根卷快捷链接直接跳过，其余主目录软链接仅在指向真实非循环目录时允许只读展示
                    if real == "/Volumes":
                        continue
                    try:
                        link_real = os.path.realpath(entry.path)
                        if not os.path.exists(link_real) or real == link_real or real.startswith(link_real + os.sep):
                            continue
                        children.append((entry.name, link_real, os.path.isdir(link_real)))
                    except OSError:
                        continue
                    continue
                children.append((entry.name, entry.path, entry.is_dir(follow_symlinks=False)))
    except PermissionError:
        return {"error": "没有读取该目录的权限（请在系统设置 → 隐私与安全性中为终端开启访问权限）", "path": real, "entries": []}

    def measure(item):
        name, fp, is_dir = item
        if is_dir:
            sz = dir_size_bytes(fp)
        else:
            try:
                sz = os.lstat(fp).st_size
            except OSError:
                sz = 0
        friendly_label, is_app_data = get_friendly_info(name, fp)
        return {
            "name": name,
            "friendlyLabel": friendly_label,
            "isAppData": is_app_data,
            "path": fp,
            "isDir": is_dir,
            "sizeBytes": sz,
            "canDeleteSimple": is_safe_user_delete_target(fp, advanced=False),
            "canDeleteAdvanced": is_safe_user_delete_target(fp, advanced=True),
            "isGitRepo": has_git_repo(fp),
        }

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        measured = list(pool.map(measure, children))

    measured = [m for m in measured if m["sizeBytes"] > 0]
    measured.sort(key=lambda x: x["sizeBytes"], reverse=True)
    top_entries = measured[:16]
    other_bytes = sum(x["sizeBytes"] for x in measured[16:])
    total = sum(x["sizeBytes"] for x in measured)
    parent = os.path.dirname(real) if real not in (HOME, "/Applications", "/Volumes") else ""
    return {
        "path": real,
        "parent": parent,
        "totalBytes": total,
        "otherBytes": other_bytes,
        "entries": top_entries,
    }


def classify_file_ext(ext: str) -> str:
    """按扩展名将大文件分为安装包、视频录屏、压缩包或其他。"""
    ext = ext.lower()
    if ext in (".dmg", ".pkg", ".iso", ".ipa", ".apk", ".xip"):
        return "installer"
    if ext in (".mp4", ".mov", ".mkv", ".avi", ".webm", ".m4v", ".flv"):
        return "video"
    if ext in (".zip", ".tar", ".gz", ".tgz", ".rar", ".7z", ".bz2", ".xz"):
        return "archive"
    return "other"


def scan_large_files(min_mb: int = 100) -> dict:
    """扫描用户日常目录中超过阈值的大文件（自动跳过代码仓库、照片图库和 App 包内部）。"""
    t0 = time.time()
    min_bytes = max(10, min_mb) * 1024 * 1024
    now = time.time()
    found = []
    seen_paths = set()
    # 只跳过确定属于依赖或环境的目录，避免误伤用户自建的 temp/local/build 普通目录
    skip_dirs = {".git", "node_modules", ".venv", "venv", "Pods", "DerivedData", "__pycache__"}

    scan_roots = [
        ("下载目录", p("Downloads"), 4),
        ("影片", p("Movies"), 3),
        ("文稿", p("Documents"), 3),
        ("桌面", p("Desktop"), 3),
        ("图片散落文件", p("Pictures"), 2),
        ("主目录根文件", HOME, 0),
    ]

    for label, root_dir, max_depth in scan_roots:
        if not os.path.isdir(root_dir):
            continue
        base_depth = root_dir.rstrip(os.sep).count(os.sep)
        for cur_root, dirs, files in os.walk(root_dir):
            depth = cur_root.rstrip(os.sep).count(os.sep) - base_depth
            # 只要包含 .git 目录或 .git 文件（兼容 worktree / submodule），即跳过整个代码仓库防止误报业务资源
            if ".git" in dirs or ".git" in files:
                dirs[:] = []
                continue
            if depth >= max_depth:
                dirs[:] = []
            else:
                # 跳过 .app/.bundle/.photoslibrary 包及隐藏构建目录
                dirs[:] = [
                    d for d in dirs
                    if d not in skip_dirs
                    and not d.startswith(".")
                    and not d.lower().endswith((".app", ".bundle", ".framework", ".photoslibrary", ".musiclibrary", ".xcodeproj", ".xcworkspace"))
                ]

            for name in files:
                if name.startswith("."):
                    continue
                fp = os.path.join(cur_root, name)
                real_fp = os.path.realpath(fp)
                if real_fp in seen_paths:
                    continue
                try:
                    st = os.lstat(fp)
                    if not os.path.isfile(fp) or os.path.islink(fp):
                        continue
                    if st.st_size >= min_bytes:
                        seen_paths.add(real_fp)
                        _, ext = os.path.splitext(name)
                        age_days = max(0, int((now - st.st_mtime) / 86400))
                        found.append({
                            "name": name,
                            "path": fp,
                            "folderLabel": label,
                            "parentDir": os.path.dirname(fp),
                            "sizeBytes": st.st_size,
                            "ext": ext.lower(),
                            "category": classify_file_ext(ext),
                            "ageDays": age_days,
                            "canDeleteSimple": is_safe_user_delete_target(fp, advanced=False),
                            "canDeleteAdvanced": is_safe_user_delete_target(fp, advanced=True),
                            "isGitRepo": False,
                        })
                except OSError:
                    continue

    found.sort(key=lambda x: x["sizeBytes"], reverse=True)
    top_files = found[:60]
    return {
        "minMb": min_mb,
        "count": len(top_files),
        "totalBytes": sum(f["sizeBytes"] for f in top_files),
        "durationSec": round(time.time() - t0, 2),
        "files": top_files,
    }


def parse_human_size_to_bytes(num_str: str, unit: str) -> int:
    """将 git lfs prune 输出的大小（如 5.2 GB / 820 MB）换算为字节数。"""
    try:
        val = float(num_str)
    except ValueError:
        return 0
    u = unit.upper()
    mult = {
        "B": 1,
        "KB": 1024,
        "KIB": 1024,
        "MB": 1024 ** 2,
        "MIB": 1024 ** 2,
        "GB": 1024 ** 3,
        "GIB": 1024 ** 3,
        "TB": 1024 ** 4,
        "TIB": 1024 ** 4,
    }.get(u, 1)
    return int(val * mult)


# 自动扫描 Git LFS 仓库时跳过的无关目录名（仅跳过确定的系统与依赖目录，不误伤个人命名）
GIT_DISCOVER_SKIP_NAMES = {
    "Library",
    "Applications",
    "Movies",
    "Music",
    "Pictures",
    "Public",
    "node_modules",
    "Pods",
    "DerivedData",
    "venv",
    "__pycache__",
    "vendor",
    "bower_components",
    "Cache",
    "Caches",
}

# 跳过这些扩展名的 macOS 目录包（内部不可能是独立项目仓库）
GIT_DISCOVER_SKIP_SUFFIXES = (
    ".app",
    ".framework",
    ".xcarchive",
    ".xcodeproj",
    ".xcworkspace",
    ".photoslibrary",
    ".musiclibrary",
    ".bundle",
    ".kext",
    ".plugin",
)


def build_git_env() -> dict:
    """构造完整的 Git / git-lfs 运行环境，避免非登录终端丢失 Homebrew 或 GUI 客户端 PATH。"""
    env = os.environ.copy()
    extra_dirs = [
        "/opt/homebrew/bin",
        "/opt/homebrew/sbin",
        "/usr/local/bin",
        "/opt/local/bin",
        os.path.join(HOME, ".local", "bin"),
        os.path.join(HOME, "bin"),
        os.path.join(HOME, ".nix-profile", "bin"),
        "/usr/local/git/bin",
        "/Library/Developer/CommandLineTools/usr/bin",
        "/Applications/Xcode.app/Contents/Developer/usr/bin",
        # 常见 macOS Git GUI 客户端内置 git-lfs 路径
        "/Applications/Fork.app/Contents/Resources/git-instance/bin",
        "/Applications/Sourcetree.app/Contents/Resources/git_local/libexec/git-core",
        "/Applications/Sourcetree.app/Contents/Resources/git_local/bin",
        "/Applications/GitHub Desktop.app/Contents/Resources/app/git/libexec/git-core",
        "/Applications/Tower.app/Contents/Resources/git/libexec/git-core",
        "/Applications/GitKraken.app/Contents/Resources/app.asar.unpacked/node_modules/dugite/git/libexec/git-core",
    ]
    current_parts = [x for x in env.get("PATH", "").split(os.pathsep) if x]
    merged = []
    seen = set()
    for d in extra_dirs + current_parts:
        if d and d not in seen and os.path.isdir(d):
            seen.add(d)
            merged.append(d)
    env["PATH"] = os.pathsep.join(merged)
    # 固定英文输出避免中文/日文 locale 影响正则解析，并禁止交互式鉴权卡死
    env["LC_ALL"] = "C"
    env["LANG"] = "C"
    env["GIT_TERMINAL_PROMPT"] = "0"
    return env


def find_git_lfs_bin(env: dict) -> str:
    """在增强后的 PATH 中定位 git-lfs 可执行文件路径。"""
    found = shutil.which("git-lfs", path=env.get("PATH", ""))
    if found:
        return found
    try:
        proc = subprocess.run(
            ["git", "lfs", "version"],
            capture_output=True,
            text=True,
            env=env,
            timeout=5,
        )
        if proc.returncode == 0:
            return "git lfs"
    except Exception:
        pass
    return ""


def resolve_git_lfs_dir(repo_dir: str) -> str:
    """解析仓库对应的 .git/lfs 真实目录（兼容普通仓库与 .git 文件形式的 worktree/submodule）。"""
    dot_git = os.path.join(repo_dir, ".git")
    if os.path.isdir(dot_git):
        lfs_dir = os.path.join(dot_git, "lfs")
        return lfs_dir if os.path.isdir(lfs_dir) else ""
    if os.path.isfile(dot_git):
        try:
            with open(dot_git, "r", encoding="utf-8", errors="ignore") as f:
                first_line = f.readline().strip()
            if first_line.lower().startswith("gitdir:"):
                raw_target = first_line.split(":", 1)[1].strip()
                git_dir = raw_target if os.path.isabs(raw_target) else os.path.normpath(os.path.join(repo_dir, raw_target))
                lfs_dir = os.path.join(git_dir, "lfs")
                if os.path.isdir(lfs_dir):
                    return lfs_dir
                # worktree 的 lfs 共享在主仓库 commondir 下
                commondir_file = os.path.join(git_dir, "commondir")
                if os.path.isfile(commondir_file):
                    with open(commondir_file, "r", encoding="utf-8", errors="ignore") as cf:
                        cd = cf.readline().strip()
                    common_path = cd if os.path.isabs(cd) else os.path.normpath(os.path.join(git_dir, cd))
                    common_lfs = os.path.join(common_path, "lfs")
                    if os.path.isdir(common_lfs):
                        return common_lfs
        except OSError:
            return ""
    return ""


def discover_git_lfs_repos(extra_roots=None) -> list:
    """自动发现主目录下及用户自定义目录中的 Git LFS 仓库（最多 4 层，智能跳过无关大目录）。"""
    search_roots = [HOME]
    for r in (CUSTOM_LFS_ROOTS + list(extra_roots or [])):
        if r and os.path.isdir(r):
            search_roots.append(os.path.realpath(os.path.expanduser(r)))

    found = []
    seen_lfs = set()
    visited_dirs = set()
    dir_count = 0
    max_dirs = 15000
    deadline = time.time() + 6.0

    def try_record_repo(candidate: str) -> bool:
        """若 candidate 是 Git 仓库则返回 True；含有效 .git/lfs 时记录去重。"""
        real = os.path.realpath(candidate)
        dot_git = os.path.join(real, ".git")
        if not os.path.exists(dot_git):
            return False
        lfs_dir = resolve_git_lfs_dir(real)
        if lfs_dir:
            real_lfs = os.path.realpath(lfs_dir)
            if real_lfs not in seen_lfs:
                seen_lfs.add(real_lfs)
                found.append(real)
        return True

    def walk(cur_dir: str, depth: int, max_depth: int):
        nonlocal dir_count
        if depth > max_depth or dir_count >= max_dirs or time.time() > deadline:
            return
        real_cur = os.path.realpath(cur_dir)
        if real_cur in visited_dirs:
            return
        visited_dirs.add(real_cur)
        dir_count += 1

        if try_record_repo(real_cur):
            # 命中仓库后不再深入内部，仅额外看一层子模块目录（若有 .gitmodules）
            if os.path.isfile(os.path.join(real_cur, ".gitmodules")):
                try:
                    with os.scandir(real_cur) as sub_it:
                        for se in sub_it:
                            if se.is_dir(follow_symlinks=False) and not se.name.startswith("."):
                                try_record_repo(se.path)
                except OSError:
                    pass
            return

        if depth == max_depth:
            return

        try:
            with os.scandir(real_cur) as it:
                for entry in it:
                    name = entry.name
                    if name.startswith(".") or name in GIT_DISCOVER_SKIP_NAMES:
                        continue
                    if name.lower().endswith(GIT_DISCOVER_SKIP_SUFFIXES):
                        continue
                    try:
                        # 顶层 2 层内允许安全跟进目录软链接（已通过 visited_dirs realpath 去重防止死循环）
                        follow_link = depth <= 1 and entry.is_symlink()
                        if not entry.is_dir(follow_symlinks=follow_link):
                            continue
                        next_path = os.path.realpath(entry.path) if follow_link else entry.path
                        if follow_link and (next_path == "/" or next_path.startswith(("/System", "/Library", "/Applications"))):
                            continue
                    except OSError:
                        continue
                    walk(next_path, depth + 1, max_depth)
        except OSError:
            return

    for root in search_roots:
        if os.path.isdir(root):
            # 主目录扫 4 层（覆盖 ~/repo、~/Desktop/工作/项目/repo 等），自定义目录扫 3 层
            walk(root, 0, 4 if os.path.realpath(root) == os.path.realpath(HOME) else 3)

    DISCOVERED_LFS_REPOS.update(found)
    return found


def scan_single_lfs_repo(repo_path: str, git_env: dict, has_lfs_cli: bool) -> dict:
    """只读检查单个 Git LFS 仓库的当前占用与可安全释放量（--dry-run）。"""
    lfs_dir = resolve_git_lfs_dir(repo_path) or os.path.join(repo_path, ".git", "lfs")
    lfs_bytes = dir_size_bytes(lfs_dir)
    branch = ""
    try:
        branch = subprocess.check_output(
            ["git", "-c", "safe.directory=*", "-C", repo_path, "rev-parse", "--abbrev-ref", "HEAD"],
            stderr=subprocess.DEVNULL,
            env=git_env,
            timeout=5,
        ).decode("utf-8", errors="ignore").strip()
    except Exception:
        branch = "unknown"

    prune_count = 0
    prune_bytes = 0
    raw_summary = ""
    if not has_lfs_cli:
        raw_summary = "未检测到 git-lfs 命令，请安装 git-lfs 后再执行瘦身"
    else:
        try:
            proc = subprocess.run(
                ["git", "-c", "safe.directory=*", "-C", repo_path, "lfs", "prune", "--dry-run"],
                capture_output=True,
                text=True,
                env=git_env,
                timeout=90,
            )
            # 大仓库进度条可能输出数 MB，只取末尾 8KB 解析汇总即可
            out = ((proc.stdout or "")[-8192:] + "\n" + (proc.stderr or "")[-8192:])
            # 典型输出：prune: 3,921 files would be pruned (5.2 GB), done.
            m = re.search(r"([\d,]+)\s+files?\s+would\s+be\s+pruned\s*\(([\d.,]+)\s*([A-Za-z]+)\)", out)
            if proc.returncode != 0:
                lines = [ln.strip() for ln in re.split(r"[\r\n]+", out) if ln.strip()]
                raw_summary = "检查异常：" + (lines[-1][-120:] if lines else f"退出码 {proc.returncode}")
            elif m:
                prune_count = int(m.group(1).replace(",", ""))
                prune_bytes = parse_human_size_to_bytes(m.group(2).replace(",", ""), m.group(3))
                raw_summary = m.group(0)
            elif "0 files would be pruned" in out or "nothing to prune" in out.lower() or "retained, done" in out.lower():
                raw_summary = "当前无超过 7 天可回收旧素材（最近活跃分支素材已保留）"
            else:
                lines = [ln.strip() for ln in re.split(r"[\r\n]+", out) if ln.strip()]
                raw_summary = lines[-1][-120:] if lines else "当前无冗余历史素材"
        except subprocess.TimeoutExpired:
            raw_summary = "扫描超时（仓库较大，可单独重试）"
        except Exception as e:
            raw_summary = f"检查失败：{e}"

    return {
        "name": os.path.basename(repo_path),
        "path": repo_path,
        "branch": branch,
        "lfsBytes": lfs_bytes,
        "pruneCount": prune_count,
        "pruneBytes": prune_bytes,
        "summary": raw_summary,
    }


def scan_git_lfs_repos() -> dict:
    """并发只读扫描本机所有 Git LFS 仓库的历史素材缓存。"""
    t0 = time.time()
    git_env = build_git_env()
    lfs_bin = find_git_lfs_bin(git_env)
    has_lfs_cli = bool(lfs_bin)

    # 即使暂未检测到 git-lfs，也依然发现仓库目录并统计 .git/lfs 体积，方便向用户清晰提示
    repo_paths = discover_git_lfs_repos()
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        repos = list(pool.map(lambda rp: scan_single_lfs_repo(rp, git_env, has_lfs_cli), repo_paths))

    repos.sort(key=lambda x: (x["pruneBytes"], x["lfsBytes"]), reverse=True)
    return {
        "installed": has_lfs_cli,
        "gitLfsPath": lfs_bin,
        "customRoots": list(CUSTOM_LFS_ROOTS),
        "durationSec": round(time.time() - t0, 2),
        "totalLfsBytes": sum(r["lfsBytes"] for r in repos),
        "totalPruneBytes": sum(r["pruneBytes"] for r in repos),
        "repos": repos,
    }


def is_allowed_lfs_repo_path(real_path: str) -> bool:
    """校验仓库路径位于当前用户主目录、本次合法发现集合或用户显式添加的扫描根目录下。"""
    if real_path.startswith(HOME + os.sep) or real_path in DISCOVERED_LFS_REPOS:
        return True
    for root in CUSTOM_LFS_ROOTS:
        real_root = os.path.realpath(root)
        if real_path == real_root or real_path.startswith(real_root + os.sep):
            return True
    return False


def prune_git_lfs_repos(repo_paths: list, dry_run: bool) -> dict:
    """对选中的 Git LFS 仓库执行纯本地 git lfs prune（不删分支、不提交不推送）。"""
    before_disk = get_disk_overview()
    git_env = build_git_env()
    results = []
    total_freed = 0

    for rp in repo_paths:
        real = os.path.realpath(str(rp)) if rp else ""
        lfs_dir = resolve_git_lfs_dir(real) if real else ""
        if not real or not is_allowed_lfs_repo_path(real) or not lfs_dir:
            results.append({
                "name": os.path.basename(real) or str(rp),
                "path": real,
                "status": "blocked",
                "freedBytes": 0,
                "message": "护栏拦截：不是允许范围内的有效 Git LFS 仓库",
            })
            continue

        before_bytes = dir_size_bytes(lfs_dir)
        cmd = ["git", "-c", "safe.directory=*", "-C", real, "lfs", "prune"]
        if dry_run:
            cmd.append("--dry-run")

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, env=git_env, timeout=180)
            out = (proc.stdout or "")[-8192:] + "\n" + (proc.stderr or "")[-8192:]
            if proc.returncode != 0:
                results.append({
                    "name": os.path.basename(real),
                    "path": real,
                    "status": "error",
                    "freedBytes": 0,
                    "message": out.strip()[-200:] or "git lfs prune 返回异常",
                })
                continue

            if dry_run:
                m = re.search(r"([\d,]+)\s+files?\s+would\s+be\s+pruned\s*\(([\d.,]+)\s*([A-Za-z]+)\)", out)
                est = parse_human_size_to_bytes(m.group(2).replace(",", ""), m.group(3)) if m else 0
                total_freed += est
                results.append({
                    "name": os.path.basename(real),
                    "path": real,
                    "status": "dry_run",
                    "freedBytes": est,
                    "message": "模拟演示完成（未删除任何本地对象，未触碰任何分支）",
                })
            else:
                after_bytes = dir_size_bytes(lfs_dir)
                freed = max(0, before_bytes - after_bytes)
                total_freed += freed
                append_log(f"GIT_LFS_PRUNE {real} | freed={freed // 1024} KB")
                results.append({
                    "name": os.path.basename(real),
                    "path": real,
                    "status": "pruned",
                    "freedBytes": freed,
                    "message": "已完成纯本地历史素材瘦身（未删分支、未提交、未推送）",
                })
        except Exception as e:
            results.append({
                "name": os.path.basename(real),
                "path": real,
                "status": "error",
                "freedBytes": 0,
                "message": str(e),
            })

    after_disk = get_disk_overview()
    return {
        "dryRun": dry_run,
        "totalFreedBytes": total_freed,
        "diskBefore": before_disk,
        "diskAfter": after_disk,
        "results": results,
    }


def check_and_auto_update(auto_pull: bool = True, timeout_sec: float = 6.0) -> dict:
    """检查工具自身所在 Git 仓库是否有远端更新；工作区干净时自动快进拉取，绝不覆盖本地改动。"""
    if not os.path.exists(os.path.join(REPO_DIR, ".git")):
        return {"status": "not_git", "autoUpdated": False, "message": "当前目录非 Git 仓库，跳过自动更新"}

    with UPDATE_LOCK:
        git_env = build_git_env()

        def run_git(args: list, timeout: float = 5.0):
            return subprocess.run(
                ["git", "-c", "safe.directory=*", "-C", REPO_DIR] + args,
                capture_output=True,
                text=True,
                env=git_env,
                timeout=timeout,
            )

        try:
            # 确认存在 origin 远端与当前分支
            remote_proc = run_git(["remote", "get-url", "origin"], timeout=3.0)
            if remote_proc.returncode != 0 or not remote_proc.stdout.strip():
                return {"status": "no_remote", "autoUpdated": False, "message": "未配置 origin 远端"}

            br_proc = run_git(["rev-parse", "--abbrev-ref", "HEAD"], timeout=3.0)
            branch = br_proc.stdout.strip() if br_proc.returncode == 0 else ""
            if not branch or branch == "HEAD":
                return {"status": "detached", "autoUpdated": False, "message": "当前处于游离提交状态，跳过自动更新"}

            cur_sha_proc = run_git(["rev-parse", "--short", "HEAD"], timeout=3.0)
            old_sha = cur_sha_proc.stdout.strip() if cur_sha_proc.returncode == 0 else ""

            # 拉取远端最新引用（设置短超时避免离线或网络慢卡顿）
            fetch_proc = run_git(
                ["-c", "http.lowSpeedLimit=1", "-c", f"http.lowSpeedTime={max(3, int(timeout_sec))}", "fetch", "--quiet", "origin", branch],
                timeout=timeout_sec,
            )
            if fetch_proc.returncode != 0:
                return {
                    "status": "offline",
                    "autoUpdated": False,
                    "currentSha": old_sha,
                    "message": "暂无法连接 Git 远端（离线继续使用本地版本）",
                }

            remote_ref = f"origin/{branch}"
            cnt_proc = run_git(["rev-list", "--count", f"HEAD..{remote_ref}"], timeout=3.0)
            behind = int(cnt_proc.stdout.strip()) if cnt_proc.returncode == 0 and cnt_proc.stdout.strip().isdigit() else 0
            if behind <= 0:
                return {
                    "status": "up_to_date",
                    "autoUpdated": False,
                    "currentSha": old_sha,
                    "branch": branch,
                    "message": f"当前已是最新版本 ({old_sha})",
                }

            msg_proc = run_git(["log", "-1", "--pretty=%s", remote_ref], timeout=3.0)
            latest_msg = msg_proc.stdout.strip() if msg_proc.returncode == 0 else ""

            # 检查已跟踪文件是否有本地未提交修改，保护用户改动不被覆盖
            dirty_proc = run_git(["status", "--porcelain", "--untracked-files=no"], timeout=3.0)
            if dirty_proc.returncode == 0 and dirty_proc.stdout.strip():
                return {
                    "status": "dirty_behind",
                    "autoUpdated": False,
                    "behind": behind,
                    "currentSha": old_sha,
                    "latestMsg": latest_msg,
                    "message": f"发现 {behind} 个新版本提交，但本地有未提交修改，已跳过自动覆盖",
                }

            diff_proc = run_git(["diff", "--name-only", f"HEAD..{remote_ref}"], timeout=3.0)
            changed_files = [ln.strip() for ln in diff_proc.stdout.splitlines() if ln.strip()] if diff_proc.returncode == 0 else []
            need_restart = any(f == "app/server.py" for f in changed_files)

            if not auto_pull:
                return {
                    "status": "available",
                    "autoUpdated": False,
                    "behind": behind,
                    "currentSha": old_sha,
                    "latestMsg": latest_msg,
                    "needRestart": need_restart,
                    "changedFiles": changed_files,
                }

            # 仅允许安全快进合并（--ff-only），绝不产生冲突标记
            pull_proc = run_git(["pull", "--ff-only", "--quiet", "origin", branch], timeout=max(10.0, timeout_sec * 2))
            if pull_proc.returncode != 0:
                return {
                    "status": "pull_failed",
                    "autoUpdated": False,
                    "behind": behind,
                    "currentSha": old_sha,
                    "latestMsg": latest_msg,
                    "message": "发现新版本但无法自动快进合并，请手动 git pull 更新",
                }

            # 拉取后恢复启动脚本可执行权限
            for rel in ("双击开始清理.command", os.path.join("app", "server.py"), os.path.join("app", "cli_fallback.command")):
                fp = os.path.join(REPO_DIR, rel)
                if os.path.isfile(fp):
                    try:
                        os.chmod(fp, 0o755)
                    except OSError:
                        pass

            new_sha_proc = run_git(["rev-parse", "--short", "HEAD"], timeout=3.0)
            new_sha = new_sha_proc.stdout.strip() if new_sha_proc.returncode == 0 else ""
            append_log(f"AUTO_UPDATE {old_sha} -> {new_sha} ({behind} commits) | {latest_msg}")
            return {
                "status": "updated",
                "autoUpdated": True,
                "behind": behind,
                "oldSha": old_sha,
                "newSha": new_sha,
                "currentSha": new_sha,
                "branch": branch,
                "latestMsg": latest_msg,
                "needRestart": need_restart,
                "changedFiles": changed_files,
                "message": f"已自动拉取最新版本（{old_sha} → {new_sha}，新增 {behind} 个更新）",
            }
        except subprocess.TimeoutExpired:
            return {"status": "offline", "autoUpdated": False, "message": "检查更新超时，已直接离线使用本地版本"}
        except Exception as e:
            return {"status": "error", "autoUpdated": False, "message": f"检查更新跳过：{e}"}


def append_log(message: str) -> None:
    """追加清理记录到用户操作日志。"""
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {message}\n")
    except OSError:
        pass


def delete_user_target(target_path: str, permanent: bool, dry_run: bool, advanced: bool = False) -> dict:
    """删除或移入废纸篓（支持文件与文件夹），按省心/高级模式执行分层护栏。"""
    if not is_safe_user_delete_target(target_path, advanced=advanced):
        msg = "省心模式保护：该目录属于系统/软件数据区，请通过软件自带功能清理或切换高级模式" if not advanced else "护栏拦截：禁止删除顶层目录或敏感凭据"
        return {"path": target_path, "status": "blocked", "freedBytes": 0, "message": msg}
    # 省心模式强制仅允许移入废纸篓，绝不执行永久删除
    effective_permanent = bool(permanent) if advanced else False
    real = os.path.realpath(target_path)
    sz = dir_size_bytes(real) if os.path.isdir(real) else (os.lstat(real).st_size if os.path.exists(real) else 0)
    if dry_run:
        return {"path": real, "status": "dry_run", "permanent": effective_permanent, "freedBytes": sz}

    if effective_permanent:
        try:
            if os.path.isdir(real) and not os.path.islink(real):
                shutil.rmtree(real)
            else:
                os.unlink(real)
            append_log(f"DELETE_PERMANENT {real} | freed={sz // 1024} KB")
            return {"path": real, "status": "deleted", "freedBytes": sz}
        except OSError as e:
            return {"path": real, "status": "error", "freedBytes": 0, "message": str(e)}

    # 移入废纸篓模式：安全移动到 ~/.Trash（精确记录目标路径，支持工具内一键「放回原处」反悔）
    trash_dir = p(".Trash")
    os.makedirs(trash_dir, exist_ok=True)
    base = os.path.basename(real)
    dst = os.path.join(trash_dir, base)
    if os.path.exists(dst):
        stem, ext = os.path.splitext(base)
        dst = os.path.join(trash_dir, f"{stem}_{int(time.time())}{ext}")
    try:
        shutil.move(real, dst)
        rec_id = secrets.token_hex(8)
        TRASH_RECORDS.insert(0, {
            "id": rec_id,
            "name": base,
            "origPath": real,
            "trashPath": dst,
            "sizeBytes": sz,
            "trashedAt": datetime.now().strftime("%H:%M:%S"),
        })
        append_log(f"MOVE_TO_TRASH {real} -> {dst} | size={sz // 1024} KB")
        return {"id": rec_id, "path": real, "trashPath": dst, "status": "trashed", "freedBytes": sz}
    except OSError as e:
        return {"path": real, "status": "error", "freedBytes": 0, "message": str(e)}


def get_restorable_trash_items() -> list:
    """返回本次会话移入废纸篓且目前仍在废纸篓中的可反悔文件列表。"""
    alive = []
    for rec in TRASH_RECORDS:
        if os.path.exists(rec["trashPath"]):
            alive.append(rec)
    return alive


def restore_from_trash(record_ids: list) -> dict:
    """反悔撤回：将废纸篓中的文件安全放回原目录（若原位置已有同名文件则自动加 _restored 避免覆盖）。"""
    id_set = set(record_ids)
    results = []
    restored_bytes = 0
    remaining = []

    for rec in TRASH_RECORDS:
        if rec["id"] not in id_set:
            remaining.append(rec)
            continue
        src = rec["trashPath"]
        orig = rec["origPath"]
        if not os.path.exists(src):
            results.append({"id": rec["id"], "name": rec["name"], "status": "missing", "message": "废纸篓中已不存在该文件"})
            continue
        dst = orig
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        if os.path.exists(dst):
            stem, ext = os.path.splitext(dst)
            dst = f"{stem}_restored_{int(time.time())}{ext}"
        try:
            shutil.move(src, dst)
            restored_bytes += rec["sizeBytes"]
            append_log(f"RESTORE_FROM_TRASH {dst} | size={rec['sizeBytes'] // 1024} KB")
            results.append({"id": rec["id"], "name": rec["name"], "restoredPath": dst, "status": "restored", "sizeBytes": rec["sizeBytes"]})
        except OSError as e:
            remaining.append(rec)
            results.append({"id": rec["id"], "name": rec["name"], "status": "error", "message": str(e)})

    TRASH_RECORDS[:] = remaining
    return {"restoredBytes": restored_bytes, "results": results, "remaining": get_restorable_trash_items()}


def clean_directory_contents(target_path: str, dry_run: bool) -> dict:
    """安全清空白名单缓存目录内文件（保留目录本身）。"""
    if not is_safe_target_path(target_path):
        return {"path": target_path, "status": "blocked", "freedBytes": 0, "message": "护栏拦截受保护路径"}
    if not os.path.exists(target_path):
        return {"path": target_path, "status": "skipped", "freedBytes": 0}

    before = dir_size_bytes(target_path)
    if dry_run:
        return {"path": target_path, "status": "dry_run", "freedBytes": before}

    errors = 0
    if os.path.isdir(target_path):
        try:
            for name in os.listdir(target_path):
                child = os.path.join(target_path, name)
                try:
                    if os.path.isdir(child) and not os.path.islink(child):
                        shutil.rmtree(child, ignore_errors=False)
                    else:
                        os.unlink(child)
                except OSError:
                    errors += 1
        except OSError:
            errors += 1
    else:
        try:
            os.unlink(target_path)
        except OSError:
            errors += 1

    after = dir_size_bytes(target_path)
    freed = max(0, before - after)
    append_log(f"CLEAN {target_path} | freed={freed // 1024} KB")
    return {
        "path": target_path,
        "status": "partial" if errors > 0 else "cleaned",
        "freedBytes": freed,
    }


def clean_old_logs(log_dir: str, dry_run: bool) -> dict:
    """仅删除超过保留天数的旧日志文件。"""
    if not is_safe_target_path(log_dir):
        return {"path": log_dir, "status": "blocked", "freedBytes": 0}
    if not os.path.isdir(log_dir):
        return {"path": log_dir, "status": "skipped", "freedBytes": 0}

    before = old_logs_size_bytes(log_dir)
    if dry_run:
        return {"path": log_dir, "status": "dry_run", "freedBytes": before}

    cutoff = time.time() - LOG_RETENTION_DAYS * 86400
    freed = 0
    for root, _, files in os.walk(log_dir):
        for name in files:
            fp = os.path.join(root, name)
            try:
                st = os.lstat(fp)
                if st.st_mtime < cutoff:
                    os.unlink(fp)
                    freed += st.st_size
            except OSError:
                continue
    append_log(f"CLEAN_OLD_LOGS {log_dir} (>{LOG_RETENTION_DAYS}d) | freed={freed // 1024} KB")
    return {"path": log_dir, "status": "cleaned", "freedBytes": freed}


def execute_clean(ids: list, dry_run: bool, sub_ids: list = None) -> dict:
    """按服务端白名单 subIds（具体软件）或 ids（大类）执行精准清理。"""
    sub_map = {}
    group_map = {}
    for g in GREEN_DEFINITIONS:
        group_map[g["id"]] = g
        for sub in g.get("subItems", []):
            sub_map[sub["id"]] = sub

    # 将前端选中的 subIds（优先）或大类 ids 展开为去重的白名单子项列表
    target_subs = []
    seen = set()
    if sub_ids:
        for sid in sub_ids:
            if sid in sub_map and sid not in seen:
                seen.add(sid)
                target_subs.append(sub_map[sid])
    else:
        for gid in ids:
            g = group_map.get(gid)
            if not g:
                continue
            for sub in g.get("subItems", []):
                if sub["id"] not in seen:
                    seen.add(sub["id"])
                    target_subs.append(sub)

    results = []
    total_freed = 0
    before_disk = get_disk_overview()

    for sub in target_subs:
        item_freed = 0
        path_results = []
        if sub["mode"] == "old_logs":
            res = clean_old_logs(sub["paths"][0], dry_run)
            item_freed += res["freedBytes"]
            path_results.append(res)
        else:
            for fp in sub["paths"]:
                if os.path.exists(fp):
                    res = clean_directory_contents(fp, dry_run)
                    item_freed += res["freedBytes"]
                    path_results.append(res)
        total_freed += item_freed
        if item_freed > 0 or any(r.get("status") == "partial" for r in path_results):
            results.append({
                "id": sub["id"],
                "name": sub["name"],
                "desc": sub["desc"],
                "freedBytes": item_freed,
                "paths": path_results,
            })

    after_disk = get_disk_overview()
    return {
        "dryRun": dry_run,
        "totalFreedBytes": total_freed,
        "diskBefore": before_disk,
        "diskAfter": after_disk,
        "results": results,
    }


def read_recent_logs(limit: int = 80) -> list:
    """读取最近清理日志。"""
    if not os.path.exists(LOG_FILE):
        return []
    try:
        with open(LOG_FILE, "r", encoding="utf-8", errors="ignore") as f:
            lines = [ln.strip() for ln in f.readlines() if ln.strip()]
        return list(reversed(lines[-limit:]))
    except OSError:
        return []


class ReusableTCPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class SafeCleanHandler(http.server.BaseHTTPRequestHandler):
    """处理前端静态页面与受 Token 保护的本地 API。"""

    def log_message(self, format, *args):
        return

    def _send_json(self, data: dict, status: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _check_token(self) -> bool:
        token = self.headers.get("X-SafeClean-Token", "")
        if not secrets.compare_digest(token, SESSION_TOKEN):
            self._send_json({"error": "无效的会话令牌"}, status=403)
            return False
        return True

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path in ("/", "/index.html"):
            qs = urllib.parse.parse_qs(parsed.query)
            if qs.get("token", [""])[0] != SESSION_TOKEN:
                self.send_response(403)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.end_headers()
                self.wfile.write("请通过双击启动器打开本工具。".encode("utf-8"))
                return
            with open(INDEX_HTML_PATH, "r", encoding="utf-8") as f:
                html = f.read().replace("__SESSION_TOKEN__", SESSION_TOKEN)
            raw = html.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
            return

        if parsed.path.startswith("/assets/"):
            qs = urllib.parse.parse_qs(parsed.query)
            req_token = qs.get("token", [""])[0] or self.headers.get("X-SafeClean-Token", "")
            if not secrets.compare_digest(req_token, SESSION_TOKEN):
                self._send_json({"error": "无效的会话令牌"}, status=403)
                return
            filename = parsed.path[len("/assets/"):]
            if filename not in ALLOWED_ASSETS:
                self._send_json({"error": "Not found"}, status=404)
                return
            asset_path = os.path.join(ASSETS_DIR, filename)
            if not os.path.isfile(asset_path):
                self._send_json({"error": "Not found"}, status=404)
                return
            with open(asset_path, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ALLOWED_ASSETS[filename])
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "private, max-age=3600")
            self.end_headers()
            self.wfile.write(data)
            return

        if not self._check_token():
            return

        if parsed.path == "/api/scan":
            self._send_json(run_full_scan())
            return

        if parsed.path == "/api/drill":
            qs = urllib.parse.parse_qs(parsed.query)
            target = qs.get("path", [HOME])[0]
            self._send_json(drill_directory(target))
            return

        if parsed.path == "/api/large-files":
            qs = urllib.parse.parse_qs(parsed.query)
            try:
                min_mb = int(qs.get("minMb", ["100"])[0])
            except ValueError:
                min_mb = 100
            self._send_json(scan_large_files(min_mb))
            return

        if parsed.path == "/api/git-lfs/scan":
            self._send_json(scan_git_lfs_repos())
            return

        if parsed.path == "/api/trash-history":
            self._send_json({"items": get_restorable_trash_items()})
            return

        if parsed.path == "/api/logs":
            self._send_json({"logFile": LOG_FILE, "lines": read_recent_logs()})
            return

        if parsed.path == "/api/ping":
            self._send_json({"ok": True, "bootId": BOOT_ID, "version": VERSION})
            return

        if parsed.path == "/api/update/check":
            qs = urllib.parse.parse_qs(parsed.query)
            auto_pull = qs.get("autoPull", ["1"])[0] != "0"
            self._send_json(check_and_auto_update(auto_pull=auto_pull, timeout_sec=6.0))
            return

        self._send_json({"error": "Not found"}, status=404)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        if not self._check_token():
            return

        length = int(self.headers.get("Content-Length", "0") or 0)
        body_raw = self.rfile.read(min(length, 1024 * 128)) if length > 0 else b"{}"
        try:
            body = json.loads(body_raw.decode("utf-8"))
        except Exception:
            self._send_json({"error": "JSON 格式错误"}, status=400)
            return

        if parsed.path == "/api/clean":
            ids = body.get("ids", [])
            sub_ids = body.get("subIds", None)
            dry_run = bool(body.get("dryRun", False))
            if not isinstance(ids, list) or (sub_ids is not None and not isinstance(sub_ids, list)):
                self._send_json({"error": "ids/subIds 必须是数组"}, status=400)
                return
            self._send_json(execute_clean(ids, dry_run, sub_ids=sub_ids))
            return

        if parsed.path in ("/api/trash", "/api/delete"):
            paths = body.get("paths", [])
            dry_run = bool(body.get("dryRun", False))
            permanent = bool(body.get("permanent", False))
            advanced = bool(body.get("advanced", False))
            if not isinstance(paths, list):
                self._send_json({"error": "paths 必须是数组"}, status=400)
                return
            results = [delete_user_target(str(fp), permanent, dry_run, advanced) for fp in paths]
            total = sum(r["freedBytes"] for r in results if r["status"] in ("trashed", "deleted", "dry_run"))
            self._send_json({"dryRun": dry_run, "permanent": permanent and advanced, "totalBytes": total, "results": results})
            return

        if parsed.path == "/api/git-lfs/prune":
            repos = body.get("repos", [])
            dry_run = bool(body.get("dryRun", False))
            if not isinstance(repos, list):
                self._send_json({"error": "repos 必须是数组"}, status=400)
                return
            self._send_json(prune_git_lfs_repos(repos, dry_run))
            return

        if parsed.path == "/api/git-lfs/pick-dir":
            # 呼出 macOS 原生选文件夹弹窗，支持将任意深层目录或外接硬盘目录加入 Git LFS 扫描范围
            try:
                proc = subprocess.run(
                    [
                        "osascript",
                        "-e",
                        'POSIX path of (choose folder with prompt "请选择存放 Git 仓库的文件夹")',
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if proc.returncode != 0:
                    self._send_json({"cancelled": True, "customRoots": list(CUSTOM_LFS_ROOTS)})
                    return
                picked = os.path.realpath(proc.stdout.strip().rstrip("/"))
                if not picked or not os.path.isdir(picked):
                    self._send_json({"error": "所选目录无效"}, status=400)
                    return
                if picked not in CUSTOM_LFS_ROOTS:
                    CUSTOM_LFS_ROOTS.append(picked)
                self._send_json({"cancelled": False, "path": picked, "customRoots": list(CUSTOM_LFS_ROOTS)})
            except Exception as e:
                self._send_json({"error": f"无法打开目录选择框：{e}"}, status=500)
            return

        if parsed.path == "/api/restore":
            ids = body.get("ids", [])
            restore_all = bool(body.get("all", False))
            if restore_all:
                ids = [r["id"] for r in get_restorable_trash_items()]
            if not isinstance(ids, list):
                self._send_json({"error": "ids 必须是数组"}, status=400)
                return
            self._send_json(restore_from_trash(ids))
            return

        if parsed.path == "/api/open-app":
            app_key = str(body.get("appKey", ""))
            candidates = ALLOWED_OPEN_APPS.get(app_key, [])
            if not candidates:
                self._send_json({"error": "不支持打开该应用"}, status=400)
                return
            for app_name in candidates:
                proc = subprocess.run(["open", "-a", app_name], capture_output=True, timeout=5)
                if proc.returncode == 0:
                    self._send_json({"ok": True, "opened": app_name})
                    return
            self._send_json({"error": "本机未找到对应应用，请手动从程序坞打开"}, status=404)
            return

        if parsed.path == "/api/reveal":
            target = str(body.get("path", ""))
            real = os.path.realpath(os.path.expanduser(target)) if target else ""
            if real and is_allowed_drill_path(real) and os.path.exists(real):
                subprocess.Popen(["open", "-R", real])
                self._send_json({"ok": True})
            else:
                self._send_json({"error": "路径不存在或无权限"}, status=400)
            return

        if parsed.path == "/api/update/restart":
            global RESTART_REQUESTED
            RESTART_REQUESTED = True
            self._send_json({"ok": True, "port": CURRENT_SERVER_PORT, "oldBootId": BOOT_ID})
            # 稍等 0.15s 确保响应完整送达浏览器，再关闭监听执行原地热重启
            threading.Timer(0.15, self.server.shutdown).start()
            return

        if parsed.path == "/api/shutdown":
            self._send_json({"ok": True})
            threading.Thread(target=self.server.shutdown, daemon=True).start()
            return

        self._send_json({"error": "Not found"}, status=404)


def main():
    global CURRENT_SERVER_PORT
    if "--auto-update-only" in sys.argv:
        res = check_and_auto_update(auto_pull=True, timeout_sec=5.0)
        if res.get("status") == "updated":
            print(f"✨ {res.get('message')}：{res.get('latestMsg', '')}")
        elif res.get("status") == "dirty_behind":
            print(f"⚠️ {res.get('message')}")
        return

    no_open = "--no-open" in sys.argv
    port = 0
    for arg in sys.argv[1:]:
        if arg.startswith("--port="):
            port = int(arg.split("=", 1)[1])

    server = ReusableTCPServer(("127.0.0.1", port), SafeCleanHandler)
    actual_port = server.server_address[1]
    CURRENT_SERVER_PORT = actual_port
    url = f"http://127.0.0.1:{actual_port}/?token={SESSION_TOKEN}"

    print("========================================================")
    print(f"  Mac 通用安全清理工具（可视化版）v{VERSION}")
    print("========================================================")
    print(f"本地服务已启动：http://127.0.0.1:{actual_port}（仅本机可访问）")
    print("提示：在网页左下角点击「退出本地服务」，或在此窗口按 Ctrl+C 即可关闭。")

    if not no_open:
        threading.Timer(0.4, lambda: webbrowser.open(url)).start()
    else:
        print(f"URL={url}")
        sys.stdout.flush()

    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()

    if RESTART_REQUESTED:
        print("\n正在加载新版本并原地无缝重启服务...")
        sys.stdout.flush()
        os.environ["SAFECLEAN_SESSION_TOKEN"] = SESSION_TOKEN
        restart_args = [sys.executable, "-B", os.path.abspath(__file__), "--no-open", f"--port={actual_port}"]
        os.execv(sys.executable, restart_args)

    print("\n服务已安全退出。")


if __name__ == "__main__":
    main()
