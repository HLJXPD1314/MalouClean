"""Built-in Chinese knowledge base for Windows system paths, software folders, and caches."""

from __future__ import annotations

import os
from dataclasses import dataclass
from typing import Optional

from core.models import SafetyLevel
from core.safety import is_under_prefix, normalize_path


@dataclass(frozen=True)
class KnowledgeEntry:
    """Metadata describing a known Windows or third-party folder/file."""

    category: str
    safety: SafetyLevel
    annotation: str


def _build_exact_path_rules() -> list[tuple[str, KnowledgeEntry]]:
    sys_drive = os.environ.get("SystemDrive", "C:").lower()
    win = normalize_path(os.environ.get("SystemRoot", f"{sys_drive}\\Windows"))
    local = normalize_path(os.environ.get("LOCALAPPDATA", ""))
    roaming = normalize_path(os.environ.get("APPDATA", ""))
    user = normalize_path(os.environ.get("USERPROFILE", ""))
    progdata = normalize_path(os.environ.get("ProgramData", f"{sys_drive}\\ProgramData"))

    rules: list[tuple[str, KnowledgeEntry]] = [
        # Windows safe caches
        (os.path.join(win, "Temp"), KnowledgeEntry("系统临时文件", SafetyLevel.SAFE, "Windows 系统运行时产生的临时文件，清理不影响系统及软件运行")),
        (os.path.join(win, "SoftwareDistribution", "Download"), KnowledgeEntry("更新缓存", SafetyLevel.SAFE, "Windows Update 已下载的系统更新安装包缓存，清理后可自动重新下载")),
        (os.path.join(win, "SoftwareDistribution", "DeliveryOptimization"), KnowledgeEntry("更新分发缓存", SafetyLevel.SAFE, "Windows 更新传递优化缓存，删除不影响系统运行")),
        (os.path.join(win, "Minidump"), KnowledgeEntry("崩溃转储", SafetyLevel.SAFE, "系统蓝屏或内核崩溃时记录的小型转储文件，仅用于事后排查")),
        (os.path.join(win, "LiveKernelReports"), KnowledgeEntry("内核错误报告", SafetyLevel.SAFE, "Windows 内核硬件错误报告缓存，可安全清理")),
        (os.path.join(win, "Prefetch"), KnowledgeEntry("预读取缓存", SafetyLevel.CAUTION, "Windows 应用预读取加速索引，删后系统会重新生成，一般无需清理")),
        (os.path.join(win, "Installer"), KnowledgeEntry("安装程序数据库", SafetyLevel.PROTECTED, "Windows MSI 安装包修复与卸载所需数据库，删除可能导致软件无法正常卸载或更新")),
        (os.path.join(win, "WinSxS"), KnowledgeEntry("系统组件存储", SafetyLevel.PROTECTED, "Windows 核心系统组件并行存储库，严禁直接删除")),
        (os.path.join(win, "System32"), KnowledgeEntry("系统核心目录", SafetyLevel.PROTECTED, "Windows 核心系统程序、DLL 与驱动程序目录，严禁修改或删除")),
        (os.path.join(win, "SysWOW64"), KnowledgeEntry("32位系统兼容层", SafetyLevel.PROTECTED, "64位 Windows 运行32位程序所需的系统核心目录")),
        (os.path.join(win, "Logs"), KnowledgeEntry("系统日志", SafetyLevel.CAUTION, "Windows 系统与 CBS 更新日志，较大时可酌情清理")),
        (os.path.join(win, "Panther"), KnowledgeEntry("系统安装日志", SafetyLevel.CAUTION, "Windows 安装与大版本升级留下的日志目录")),
        (os.path.join(progdata, "Microsoft", "Windows", "WER"), KnowledgeEntry("错误报告", SafetyLevel.SAFE, "Windows 错误报告队列与归档缓存，可安全删除")),
        (os.path.join(progdata, "Package Cache"), KnowledgeEntry("安装程序包缓存", SafetyLevel.CAUTION, "Visual Studio / 运行库等安装程序缓存，删除后可能影响对应软件修复或卸载")),
        (f"{sys_drive}\\Windows.old", KnowledgeEntry("旧版系统备份", SafetyLevel.CAUTION, "系统升级后保留的旧版 Windows 备份，若已稳定无需回退可清理")),
    ]

    if local:
        rules.extend([
            (os.path.join(local, "Temp"), KnowledgeEntry("用户临时文件", SafetyLevel.SAFE, "当前用户的软件临时文件目录，清理不影响软件运行")),
            (os.path.join(local, "CrashDumps"), KnowledgeEntry("崩溃转储", SafetyLevel.SAFE, "应用程序崩溃转储文件（.dmp），仅用于开发调试，可安全清理")),
            (os.path.join(local, "D3DSCache"), KnowledgeEntry("图形着色器缓存", SafetyLevel.SAFE, "Direct3D 着色器编译缓存，删除后游戏/软件会自动重建")),
            (os.path.join(local, "Microsoft", "Windows", "Explorer"), KnowledgeEntry("缩略图缓存", SafetyLevel.CAUTION, "资源管理器图片/视频缩略图与图标缓存数据库")),
            (os.path.join(local, "Microsoft", "Windows", "INetCache"), KnowledgeEntry("系统网络缓存", SafetyLevel.SAFE, "Windows IE/系统组件网页临时缓存")),
            (os.path.join(local, "NVIDIA", "DXCache"), KnowledgeEntry("显卡着色器缓存", SafetyLevel.SAFE, "NVIDIA DirectX 着色器缓存，可安全清理，下次运行游戏自动重建")),
            (os.path.join(local, "NVIDIA", "GLCache"), KnowledgeEntry("显卡OpenGL缓存", SafetyLevel.SAFE, "NVIDIA OpenGL 着色器缓存，可安全清理")),
            (os.path.join(local, "AMD", "DxCache"), KnowledgeEntry("显卡着色器缓存", SafetyLevel.SAFE, "AMD DirectX 着色器缓存，可安全清理")),
            (os.path.join(local, "Intel", "ShaderCache"), KnowledgeEntry("核显着色器缓存", SafetyLevel.SAFE, "Intel 核显着色器缓存，可安全清理")),
            (os.path.join(local, "pip", "Cache"), KnowledgeEntry("开发包缓存", SafetyLevel.SAFE, "Python pip 下载安装包缓存，清理不影响已安装环境")),
            (os.path.join(local, "uv", "cache"), KnowledgeEntry("开发包缓存", SafetyLevel.SAFE, "Python uv 包管理器缓存，清理不影响现有项目")),
            (os.path.join(local, "npm-cache"), KnowledgeEntry("开发包缓存", SafetyLevel.SAFE, "Node.js npm 下载缓存，清理不影响已安装依赖")),
            (os.path.join(local, "Yarn", "Cache"), KnowledgeEntry("开发包缓存", SafetyLevel.SAFE, "Yarn 包管理器下载缓存")),
            (os.path.join(local, "Google", "Chrome", "User Data"), KnowledgeEntry("浏览器数据", SafetyLevel.PROTECTED, "Chrome 浏览器用户配置目录（含书签、密码、登录状态），仅可清理内部 Cache 子目录")),
            (os.path.join(local, "Microsoft", "Edge", "User Data"), KnowledgeEntry("浏览器数据", SafetyLevel.PROTECTED, "Edge 浏览器用户配置目录（含收藏夹、登录信息），仅可清理内部 Cache 子目录")),
            (os.path.join(local, "JetBrains"), KnowledgeEntry("IDE配置与索引", SafetyLevel.CAUTION, "JetBrains IDE（PyCharm/IDEA等）缓存、索引与插件目录")),
            (os.path.join(local, "Docker"), KnowledgeEntry("容器数据", SafetyLevel.CAUTION, "Docker Desktop 镜像、容器卷与虚拟磁盘数据（vhdx），删除将丢失本地容器")),
            (os.path.join(local, "Packages"), KnowledgeEntry("应用商店数据", SafetyLevel.PROTECTED, "Microsoft Store UWP 应用沙盒配置与本地数据目录")),
            (os.path.join(local, "Programs"), KnowledgeEntry("用户安装软件", SafetyLevel.PROTECTED, "安装在当前用户目录下的软件本体（如 VS Code、Python、Cursor 等）")),
            (os.path.join(local, "Microsoft", "OneDrive"), KnowledgeEntry("网盘同步程序", SafetyLevel.PROTECTED, "Microsoft OneDrive 客户端程序及配置")),
            (os.path.join(local, "Tencent"), KnowledgeEntry("腾讯软件数据", SafetyLevel.CAUTION, "腾讯系软件本地组件及缓存目录")),
            (os.path.join(local, "NetEase"), KnowledgeEntry("网易软件数据", SafetyLevel.CAUTION, "网易云音乐/游戏等客户端本地缓存数据")),
            (os.path.join(local, "Bytedance"), KnowledgeEntry("字节软件数据", SafetyLevel.CAUTION, "剪映/飞书/抖音等字节系软件本地缓存或组件")),
            (os.path.join(local, "JianyingPro"), KnowledgeEntry("剪辑软件缓存", SafetyLevel.CAUTION, "剪映专业版本地工程缓存与素材代理文件")),
            (os.path.join(local, "Steam"), KnowledgeEntry("游戏平台缓存", SafetyLevel.SAFE, "Steam 网页与界面缓存数据")),
            (os.path.join(local, "EpicGamesLauncher"), KnowledgeEntry("游戏平台缓存", SafetyLevel.CAUTION, "Epic Games 启动器本地缓存与日志")),
            (os.path.join(local, "Riot Games"), KnowledgeEntry("游戏客户端数据", SafetyLevel.CAUTION, "拳头游戏客户端本地日志与缓存")),
            (os.path.join(local, "Discord"), KnowledgeEntry("通讯软件", SafetyLevel.PROTECTED, "Discord 客户端安装与运行目录")),
        ])

    if roaming:
        rules.extend([
            (os.path.join(roaming, "npm-cache"), KnowledgeEntry("开发包缓存", SafetyLevel.SAFE, "Node.js npm 旧版缓存目录")),
            (os.path.join(roaming, "Tencent"), KnowledgeEntry("腾讯软件配置", SafetyLevel.CAUTION, "QQ/TIM/微信等软件个人配置与本地记录，谨慎清理")),
            (os.path.join(roaming, "Kingsoft"), KnowledgeEntry("WPS办公配置", SafetyLevel.CAUTION, "WPS Office 个人模板、云文档缓存与配置")),
            (os.path.join(roaming, "Adobe"), KnowledgeEntry("Adobe软件数据", SafetyLevel.CAUTION, "Adobe 系列软件配置、插件与媒体缓存")),
            (os.path.join(roaming, "Code"), KnowledgeEntry("编辑器配置", SafetyLevel.CAUTION, "VS Code 用户设置、插件配置与内部缓存")),
            (os.path.join(roaming, "Cursor"), KnowledgeEntry("编辑器配置", SafetyLevel.CAUTION, "Cursor 编辑器用户设置、聊天记录与内部缓存")),
            (os.path.join(roaming, "BaiduNetdisk"), KnowledgeEntry("网盘配置", SafetyLevel.CAUTION, "百度网盘客户端配置与传输记录")),
            (os.path.join(roaming, "Feishu"), KnowledgeEntry("办公软件数据", SafetyLevel.CAUTION, "飞书桌面端本地配置与缓存")),
            (os.path.join(roaming, "DingTalk"), KnowledgeEntry("办公软件数据", SafetyLevel.CAUTION, "钉钉桌面端本地配置与缓存")),
            (os.path.join(roaming, "SogouPY"), KnowledgeEntry("输入法词库", SafetyLevel.CAUTION, "搜狗输入法个人词库、皮肤与配置")),
            (os.path.join(roaming, "Thunder"), KnowledgeEntry("下载工具数据", SafetyLevel.CAUTION, "迅雷客户端配置与任务历史")),
            (os.path.join(roaming, "Spotify"), KnowledgeEntry("音乐软件缓存", SafetyLevel.CAUTION, "Spotify 音频缓存与个人设置")),
        ])

    if user:
        rules.extend([
            (os.path.join(user, "Downloads"), KnowledgeEntry("下载文件夹", SafetyLevel.CAUTION, "浏览器与系统默认下载目录，内含用户自行下载的安装包或文件，需手动核对后清理")),
            (os.path.join(user, "WeChat Files"), KnowledgeEntry("微信聊天文件", SafetyLevel.CAUTION, "微信 PC 版聊天记录、图片与接收的文件，清理会丢失聊天文件，仅建议清理 Cache 子目录")),
            (os.path.join(user, "Documents", "WeChat Files"), KnowledgeEntry("微信聊天文件", SafetyLevel.CAUTION, "微信 PC 版聊天记录与文件目录，谨慎操作")),
            (os.path.join(user, "Documents", "Tencent Files"), KnowledgeEntry("QQ聊天文件", SafetyLevel.CAUTION, "QQ/TIM 聊天记录与接收文件目录，谨慎操作")),
            (os.path.join(user, ".gradle"), KnowledgeEntry("构建缓存", SafetyLevel.CAUTION, "Gradle 构建工具依赖缓存，清理后下次编译会重新下载")),
            (os.path.join(user, ".m2"), KnowledgeEntry("Maven仓库", SafetyLevel.CAUTION, "Java Maven 本地依赖仓库，删除后需重新联网拉取")),
            (os.path.join(user, ".conda"), KnowledgeEntry("Conda环境", SafetyLevel.CAUTION, "Anaconda/Miniconda 虚拟环境与包缓存（仅 pkgs 可安全清理）")),
            (os.path.join(user, ".ollama"), KnowledgeEntry("本地大模型", SafetyLevel.CAUTION, "Ollama 本地大语言模型权重文件，体积较大，删除需重新下载模型")),
            (os.path.join(user, ".cache"), KnowledgeEntry("开发与模型缓存", SafetyLevel.CAUTION, "HuggingFace / PyTorch / Playwright 等开发工具缓存目录")),
            (os.path.join(user, ".vscode"), KnowledgeEntry("编辑器插件", SafetyLevel.PROTECTED, "VS Code 已安装扩展插件目录")),
            (os.path.join(user, ".cursor"), KnowledgeEntry("编辑器插件", SafetyLevel.PROTECTED, "Cursor 已安装扩展插件与配置目录")),
        ])

    return [(normalize_path(p), entry) for p, entry in rules]


_EXACT_RULES = _build_exact_path_rules()

# Exact folder/file names that are almost universally safe caches or temp files
_SAFE_DIR_NAMES: dict[str, KnowledgeEntry] = {
    "cache": KnowledgeEntry("软件缓存", SafetyLevel.SAFE, "通用应用缓存目录，清理后软件会自动重建，不影响正常功能"),
    "caches": KnowledgeEntry("软件缓存", SafetyLevel.SAFE, "应用缓存目录，可安全清理"),
    "code cache": KnowledgeEntry("脚本编译缓存", SafetyLevel.SAFE, "Chromium/Electron 引擎 JS 字节码缓存，可安全清理"),
    "gpucache": KnowledgeEntry("GPU渲染缓存", SafetyLevel.SAFE, "显卡渲染着色器缓存，清理不影响软件运行"),
    "grshadercache": KnowledgeEntry("着色器缓存", SafetyLevel.SAFE, "Skia/ANGLE 图形着色器缓存，可安全清理"),
    "dawncache": KnowledgeEntry("WebGPU缓存", SafetyLevel.SAFE, "图形后端着色器缓存，可安全清理"),
    "shadercache": KnowledgeEntry("着色器缓存", SafetyLevel.SAFE, "图形着色器缓存，可安全清理"),
    "cacheddata": KnowledgeEntry("缓存数据", SafetyLevel.SAFE, "Electron/VS Code 运行缓存数据，可安全清理"),
    "cachedextensions": KnowledgeEntry("扩展缓存", SafetyLevel.SAFE, "编辑器扩展安装包缓存"),
    "cachedextensionvsixs": KnowledgeEntry("扩展安装包缓存", SafetyLevel.SAFE, "VS Code/Cursor 旧扩展包缓存，可安全清理"),
    "crashpad": KnowledgeEntry("崩溃报告缓存", SafetyLevel.SAFE, "应用程序崩溃报告收集目录，可安全清理"),
    "crashdumps": KnowledgeEntry("崩溃转储", SafetyLevel.SAFE, "程序异常崩溃转储文件目录，可安全清理"),
    "minidump": KnowledgeEntry("崩溃转储", SafetyLevel.SAFE, "系统小型内存转储目录，可安全清理"),
    "temp": KnowledgeEntry("临时目录", SafetyLevel.SAFE, "临时文件目录，可安全清理"),
    "tmp": KnowledgeEntry("临时目录", SafetyLevel.SAFE, "临时文件目录，可安全清理"),
    "logs": KnowledgeEntry("运行日志", SafetyLevel.SAFE, "软件运行日志文件目录，删除不影响功能"),
    "log": KnowledgeEntry("运行日志", SafetyLevel.SAFE, "软件运行日志文件目录，删除不影响功能"),
    "htmlcache": KnowledgeEntry("网页缓存", SafetyLevel.SAFE, "内置浏览器网页资源缓存，可安全清理"),
    "webcache": KnowledgeEntry("网页缓存", SafetyLevel.SAFE, "内置网页缓存目录，可安全清理"),
    "__pycache__": KnowledgeEntry("Python字节码缓存", SafetyLevel.SAFE, "Python 编译生成的 .pyc 字节码缓存，运行时会自动重建"),
    ".pytest_cache": KnowledgeEntry("测试缓存", SafetyLevel.SAFE, "pytest 测试框架缓存目录，可安全清理"),
    ".mypy_cache": KnowledgeEntry("类型检查缓存", SafetyLevel.SAFE, "mypy 静态检查缓存目录，可安全清理"),
    ".ruff_cache": KnowledgeEntry("代码检查缓存", SafetyLevel.SAFE, "Ruff 代码检查缓存目录，可安全清理"),
    "service worker": KnowledgeEntry("离线网页缓存", SafetyLevel.SAFE, "浏览器/Electron Service Worker 缓存，可安全清理"),
    "blob_storage": KnowledgeEntry("临时二进制缓存", SafetyLevel.SAFE, "浏览器临时 Blob 存储，可安全清理"),
}

_CAUTION_DIR_NAMES: dict[str, KnowledgeEntry] = {
    "node_modules": KnowledgeEntry("Node依赖包", SafetyLevel.CAUTION, "Node.js 项目依赖目录（可通过 npm install 重新安装，但直接删除会影响当前本地项目运行）"),
    ".venv": KnowledgeEntry("Python虚拟环境", SafetyLevel.CAUTION, "Python 虚拟环境目录，若对应项目不再使用可清理"),
    "venv": KnowledgeEntry("Python虚拟环境", SafetyLevel.CAUTION, "Python 虚拟环境目录，若对应项目不再使用可清理"),
    "backup": KnowledgeEntry("备份目录", SafetyLevel.CAUTION, "数据或配置备份目录，请确认内容不再需要后再删除"),
    "backups": KnowledgeEntry("备份目录", SafetyLevel.CAUTION, "备份文件目录，请确认不再需要后再删除"),
    "old": KnowledgeEntry("旧版本归档", SafetyLevel.CAUTION, "历史旧版文件或归档目录"),
    "download": KnowledgeEntry("下载目录", SafetyLevel.CAUTION, "软件或系统下载文件目录，可能包含有用文件"),
    "downloads": KnowledgeEntry("下载目录", SafetyLevel.CAUTION, "下载目录，可能包含用户下载的有用资源"),
    "filecache": KnowledgeEntry("文件缓存", SafetyLevel.CAUTION, "应用接收或预览的文件缓存"),
    "msg": KnowledgeEntry("聊天记录", SafetyLevel.CAUTION, "疑似聊天消息数据库目录，清理可能丢失本地消息记录"),
    "filestorage": KnowledgeEntry("聊天文件存储", SafetyLevel.CAUTION, "微信等聊天软件本地图片、视频与文件存储目录，谨慎清理"),
}

_SAFE_FILE_EXTS: dict[str, KnowledgeEntry] = {
    ".tmp": KnowledgeEntry("临时文件", SafetyLevel.SAFE, "软件或系统生成的临时文件（.tmp），通常可安全删除"),
    ".temp": KnowledgeEntry("临时文件", SafetyLevel.SAFE, "临时文件（.temp），可安全删除"),
    ".log": KnowledgeEntry("日志文件", SafetyLevel.SAFE, "程序运行日志文件（.log），删除不影响程序正常运行"),
    ".dmp": KnowledgeEntry("崩溃转储文件", SafetyLevel.SAFE, "程序或系统崩溃内存转储（.dmp），仅用于调试排错"),
    ".bak": KnowledgeEntry("旧备份文件", SafetyLevel.CAUTION, "软件生成的备份文件（.bak），确认无需恢复后可删除"),
    ".old": KnowledgeEntry("旧版本文件", SafetyLevel.CAUTION, "更新替换后留下的旧文件（.old）"),
}


def lookup_known_path(path: str, name: str, is_dir: bool) -> Optional[KnowledgeEntry]:
    """Look up a path or node name in the built-in Chinese knowledge base."""
    norm = normalize_path(path)
    low_name = name.strip().lower()

    # 1. Exact path match first
    for rule_path, entry in _EXACT_RULES:
        if norm == rule_path:
            return entry

    # 2. Check inside specific well-known subpaths (e.g., Chrome/Edge User Data caches)
    if is_dir and low_name in _SAFE_DIR_NAMES:
        # Don't blanket-mark C:\Windows\Temp children? Actually children inside Temp are safe.
        return _SAFE_DIR_NAMES[low_name]

    if is_dir and low_name in _CAUTION_DIR_NAMES:
        return _CAUTION_DIR_NAMES[low_name]

    # 3. Prefix inheritance for known safe cache roots (e.g., files inside C:\Windows\Temp)
    for rule_path, entry in _EXACT_RULES:
        if entry.safety == SafetyLevel.SAFE and is_under_prefix(norm, rule_path):
            return KnowledgeEntry(entry.category, SafetyLevel.SAFE, f"位于【{entry.category}】内的缓存/临时项，可安全清理")

    # 4. File extension knowledge
    if not is_dir:
        _, ext = os.path.splitext(low_name)
        if low_name.startswith("thumbcache_") and ext == ".db":
            return KnowledgeEntry("缩略图缓存", SafetyLevel.SAFE, "Windows 资源管理器图片/视频缩略图缓存文件，删除后自动重建")
        if ext in _SAFE_FILE_EXTS:
            return _SAFE_FILE_EXTS[ext]
        if ext in (".exe", ".msi", ".msix") and any(k in low_name for k in ("setup", "install", "update", "installer")):
            return KnowledgeEntry("安装包文件", SafetyLevel.CAUTION, "软件安装包文件，若软件已安装完成通常可删除以节省空间")

    return None
