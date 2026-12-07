"""Three-layer file/folder classification, uninstalled-residual detection, and suspected-purpose analyzer."""

from __future__ import annotations

import os
import time
from collections import Counter

from core.installed_apps import InstalledAppInventory
from core.knowledge_base import lookup_known_path
from core.models import SafetyLevel, ScanNode, format_size
from core.pe_info import read_pe_version_info
from core.safety import (
    build_running_process_index,
    is_hard_protected,
    is_path_in_use_by_process,
    normalize_path,
)

_EXT_GROUPS = {
    "media": {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".flv", ".mp3", ".wav", ".flac", ".aac", ".m4a"},
    "image": {".jpg", ".jpeg", ".png", ".gif", ".bmp", ".webp", ".tiff", ".psd", ".raw", ".heic", ".svg"},
    "doc": {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".txt", ".md", ".csv", ".wps"},
    "archive": {".zip", ".rar", ".7z", ".tar", ".gz", ".xz", ".iso", ".cab"},
    "installer": {".exe", ".msi", ".msix", ".appx"},
    "code": {".py", ".js", ".ts", ".tsx", ".jsx", ".java", ".go", ".rs", ".cpp", ".c", ".h", ".cs", ".vue", ".html", ".css", ".json", ".yaml", ".yml"},
    "log_tmp": {".log", ".tmp", ".temp", ".dmp", ".bak", ".old", ".etl", ".cache"},
    "binary": {".exe", ".dll", ".sys", ".ocx"},
}

_PROJECT_MARKERS = {".git", "package.json", "pyproject.toml", "cargo.toml", "go.mod", "pom.xml", "requirements.txt"}
_APP_CONTAINER_NAMES = {
    "program files",
    "program files (x86)",
    "programdata",
    "software",
    "apps",
    "app",
    "tools",
    "games",
    "game",
    "appdata",
    "local",
    "roaming",
    "locallow",
}
_SAFE_CLEAN_DIR_TOKENS = ("cache", "temp", "tmp", "logs", "crash", "dump", "shadercache", "gpucache")


def _inspect_direct_children(node: ScanNode) -> dict:
    """Summarize immediate children extensions, markers, and sample PE metadata."""
    ext_counts: Counter[str] = Counter()
    ext_bytes: Counter[str] = Counter()
    child_names: set[str] = set()
    pe_samples: list[dict[str, str]] = []
    uninstaller_like = False

    # Inspect direct children (plus 1-level shallow binary peek if needed)
    candidates = list(node.children[:120])
    pe_paths: list[str] = []

    for ch in candidates:
        low = ch.name.lower()
        child_names.add(low)
        if ch.is_dir:
            if low in _PROJECT_MARKERS:
                ext_counts["__marker__"] += 1
            for sub in ch.children[:30]:
                if not sub.is_dir and sub.name.lower().endswith(".exe") and len(pe_paths) < 4:
                    pe_paths.append(sub.path)
            continue

        _, ext = os.path.splitext(low)
        ext_counts[ext] += 1
        ext_bytes[ext] += ch.size
        if ext in (".exe", ".dll") and len(pe_paths) < 4:
            pe_paths.append(ch.path)
        if "unins" in low or "uninstall" in low or low.endswith(".dat"):
            if "unins" in low or "uninstall" in low:
                uninstaller_like = True

    for p in pe_paths[:3]:
        info = read_pe_version_info(p)
        if info:
            pe_samples.append(info)

    return {
        "ext_counts": ext_counts,
        "ext_bytes": ext_bytes,
        "child_names": child_names,
        "pe_samples": pe_samples,
        "uninstaller_like": uninstaller_like,
    }


def _infer_suspected_purpose(node: ScanNode, summary: dict) -> str:
    """Produce a clear Chinese suspected-purpose description from directory features."""
    if node.file_count == 0 and node.dir_count == 0:
        return "空文件夹（无任何文件，通常可安全删除）"

    child_names: set[str] = summary["child_names"]
    ext_counts: Counter[str] = summary["ext_counts"]
    ext_bytes: Counter[str] = summary["ext_bytes"]
    pe_samples: list[dict[str, str]] = summary["pe_samples"]

    # Code project detection
    matched_markers = sorted(child_names & _PROJECT_MARKERS)
    if matched_markers:
        return f"疑似代码开发项目目录（检测到项目标识: {', '.join(matched_markers[:3])}）"

    total_files = sum(ext_counts.values())
    if total_files == 0:
        return f"仅包含 {node.dir_count} 个子目录的嵌套文件夹（当前层级无直接文件）"

    def group_ratio(group_name: str) -> tuple[float, int]:
        exts = _EXT_GROUPS[group_name]
        cnt = sum(ext_counts[e] for e in exts)
        bts = sum(ext_bytes[e] for e in exts)
        return (cnt / total_files, bts)

    if pe_samples:
        sample = pe_samples[0]
        prod = sample.get("ProductName") or sample.get("FileDescription") or ""
        comp = sample.get("CompanyName") or ""
        label = " - ".join(x for x in (comp, prod) if x)
        if label:
            return f"疑似应用程序目录（内置程序特征: {label}）"

    log_ratio, _ = group_ratio("log_tmp")
    if log_ratio >= 0.7:
        return "疑似纯日志/临时/备份残留文件集合"

    media_ratio, _ = group_ratio("media")
    if media_ratio >= 0.5:
        return "疑似影音/音频素材目录（主要为视频或音频文件）"

    img_ratio, _ = group_ratio("image")
    if img_ratio >= 0.5:
        return "疑似图片/设计素材目录（主要为图像文件）"

    doc_ratio, _ = group_ratio("doc")
    if doc_ratio >= 0.5:
        return "疑似办公文档/资料目录（PDF/Office/文本类文件）"

    inst_ratio, _ = group_ratio("installer")
    arch_ratio, _ = group_ratio("archive")
    if inst_ratio >= 0.4 and any(k in ch for ch in child_names for k in ("setup", "install", "update")):
        return "疑似软件安装包集合（包含多个安装程序）"
    if arch_ratio >= 0.5:
        return "疑似压缩归档/镜像文件目录（ZIP/RAR/7Z/ISO 等）"

    code_ratio, _ = group_ratio("code")
    if code_ratio >= 0.5:
        return "疑似源码或脚本配置目录"

    top_exts = [e or "(无后缀)" for e, _ in ext_counts.most_common(3) if e != "__marker__"]
    age_days = int((time.time() - node.mtime) / 86400) if node.mtime else 0
    age_hint = f"，最近更新于约 {age_days} 天前" if age_days > 30 else ""
    return f"疑似自定义数据目录（主要文件类型: {', '.join(top_exts) or '混合文件'}{age_hint}）"


def _is_inside_app_container(path: str) -> bool:
    parts = normalize_path(path).split("\\")
    if len(parts) <= 2:
        # Top-level folder on a drive like D:\SomeSoftware
        return True
    parent_name = parts[-2] if len(parts) >= 2 else ""
    grand_name = parts[-3] if len(parts) >= 3 else ""
    return parent_name in _APP_CONTAINER_NAMES or grand_name in _APP_CONTAINER_NAMES


def classify_deep_c_node(
    node: ScanNode,
    inventory: InstalledAppInventory,
    running_dirs: set[str],
    running_index: tuple[set[str], set[str]] | None = None,
    fast_bulk: bool = False,
) -> None:
    """Classify a ScanNode during Deep C: Drive Scan."""
    if node.parent is None and not node.category == "__subroot__":
        node.safety = SafetyLevel.PROTECTED
        node.category = "磁盘根目录"
        node.annotation = "C 盘根目录，仅用于浏览结构"
        return

    if node.access_denied:
        node.safety = SafetyLevel.PROTECTED
        node.category = "系统受限访问"
        node.annotation = "受 Windows 内核或 TrustedInstaller 权限保护，禁止修改"
        return

    protected, reason = is_hard_protected(node.path)
    if protected:
        node.safety = SafetyLevel.PROTECTED
        node.category = "系统/核心保护"
        node.annotation = reason
        return

    kb = lookup_known_path(node.path, node.name, node.is_dir)
    if kb is not None:
        node.safety = kb.safety
        node.category = kb.category
        node.annotation = kb.annotation
        # Still protect if running process lives right here and it's not a pure safe cache
        if node.safety != SafetyLevel.SAFE and is_path_in_use_by_process(node.path, running_dirs, running_index):
            node.safety = SafetyLevel.PROTECTED
            node.annotation = f"{kb.annotation}（当前有程序正在此目录运行）"
        return

    # Running process protection
    if is_path_in_use_by_process(node.path, running_dirs, running_index):
        node.safety = SafetyLevel.PROTECTED
        node.category = "运行中程序"
        node.annotation = "检测到当前有正在运行的进程位于此目录，禁止清理"
        return

    # Installed software protection
    matched_app = inventory.match_path(node.path)
    if matched_app:
        node.safety = SafetyLevel.PROTECTED
        node.category = "已安装软件"
        node.annotation = f"已安装软件【{matched_app.name}】本体目录，清理会破坏软件运行"
        return

    contained_app = inventory.contains_installed_app(node.path) if node.is_dir else None
    if contained_app:
        node.safety = SafetyLevel.PROTECTED
        node.category = "软件父级目录"
        node.annotation = f"内部包含已安装软件【{contained_app.name}】，不可整目录删除"
        return

    # Heuristic analysis for remaining nodes
    low = node.name.lower()
    if node.is_dir:
        if node.file_count == 0 and node.dir_count == 0:
            node.safety = SafetyLevel.SAFE
            node.category = "空文件夹"
            node.annotation = "空目录，不占用空间，可安全清理"
            return

        if any(tok == low or low.endswith(f"_{tok}") or low.endswith(f"-{tok}") for tok in _SAFE_CLEAN_DIR_TOKENS):
            node.safety = SafetyLevel.SAFE
            node.category = "软件缓存/日志"
            node.annotation = "目录命名特征为缓存或日志目录，通常可安全清理"
            return

        summary = _inspect_direct_children(node)
        suspected = _infer_suspected_purpose(node, summary)

        # Check if directory is inside AppData/ProgramData and looks like uninstalled residual
        norm = normalize_path(node.path)
        if ("\\appdata\\" in norm or "\\programdata\\" in norm) and _is_inside_app_container(node.path):
            app_by_name = inventory.match_name(node.name)
            if app_by_name:
                node.safety = SafetyLevel.CAUTION
                node.category = "软件本地数据"
                node.annotation = f"疑似软件【{app_by_name.name}】的本地配置或数据目录，谨慎清理"
                return
            if summary["ext_counts"] and sum(summary["ext_counts"][e] for e in _EXT_GROUPS["log_tmp"]) / max(1, sum(summary["ext_counts"].values())) >= 0.7:
                node.safety = SafetyLevel.SAFE
                node.category = "残留缓存/日志"
                node.annotation = "仅包含日志/临时文件的疑似残留目录，可安全清理"
                return

        node.safety = SafetyLevel.CAUTION
        node.category = "未知/需确认"
        node.annotation = suspected
    else:
        _, ext = os.path.splitext(low)
        if ext in _EXT_GROUPS["log_tmp"]:
            node.safety = SafetyLevel.SAFE
            node.category = "临时/日志文件"
            node.annotation = f"临时或日志文件（{ext}），通常可安全清理"
        elif ext in (".exe", ".dll", ".sys"):
            info_txt = ""
            if not fast_bulk:
                pe = read_pe_version_info(node.path)
                prod = pe.get("ProductName") or pe.get("FileDescription") or ""
                comp = pe.get("CompanyName") or ""
                info_txt = " - ".join(x for x in (comp, prod) if x)
            node.safety = SafetyLevel.CAUTION
            node.category = "可执行/组件文件"
            node.annotation = f"可执行文件或组件（{info_txt}）" if info_txt else "独立可执行程序或动态库文件，清理前请确认用途"
        else:
            node.safety = SafetyLevel.CAUTION
            node.category = "普通文件"
            node.annotation = f"普通文件（类型: {ext or '无后缀'}，大小 {format_size(node.size)}），请确认无用后再清理"


def classify_other_drive_node(
    node: ScanNode,
    inventory: InstalledAppInventory,
    running_dirs: set[str],
    running_index: tuple[set[str], set[str]] | None = None,
    fast_bulk: bool = False,
) -> None:
    """Classify a ScanNode on D:/E:/F: with uninstalled-residual & suspected-purpose analysis."""
    if node.parent is None and not node.category == "__subroot__":
        node.safety = SafetyLevel.PROTECTED
        node.category = "磁盘根目录"
        node.annotation = f"扫描根路径 {node.path}"
        return

    if node.access_denied:
        node.safety = SafetyLevel.PROTECTED
        node.category = "受限访问"
        node.annotation = "无权限读取此目录"
        return

    protected, reason = is_hard_protected(node.path)
    if protected:
        node.safety = SafetyLevel.PROTECTED
        node.category = "系统保护"
        node.annotation = reason
        return

    if is_path_in_use_by_process(node.path, running_dirs, running_index) or inventory.is_running_or_service(node.path):
        node.safety = SafetyLevel.PROTECTED
        node.category = "运行中程序/服务"
        node.annotation = "检测到正在运行的程序或系统服务位于此目录，不可清理"
        return

    matched_app = inventory.match_path(node.path)
    if matched_app:
        node.safety = SafetyLevel.PROTECTED
        node.category = "已安装软件"
        node.annotation = f"在用已安装软件【{matched_app.name}】目录，清理会影响软件运行"
        return

    if node.is_dir:
        contained_app = inventory.contains_installed_app(node.path)
        if contained_app:
            node.safety = SafetyLevel.PROTECTED
            node.category = "软件集合目录"
            node.annotation = f"包含已安装软件【{contained_app.name}】，请展开子目录单独处理残留项"
            return

        kb = lookup_known_path(node.path, node.name, True)
        if kb is not None and kb.safety == SafetyLevel.SAFE:
            node.safety = SafetyLevel.SAFE
            node.category = kb.category
            node.annotation = kb.annotation
            return

        summary = _inspect_direct_children(node)
        suspected = _infer_suspected_purpose(node, summary)
        app_by_name = inventory.match_name(node.name)

        # Uninstalled software residual detection
        if _is_inside_app_container(node.path) and app_by_name is None:
            pe_samples: list[dict[str, str]] = summary["pe_samples"]
            ext_counts: Counter[str] = summary["ext_counts"]
            total_files = sum(ext_counts.values())
            log_ratio = (
                sum(ext_counts[e] for e in _EXT_GROUPS["log_tmp"]) / total_files
                if total_files > 0
                else 0.0
            )
            bin_count = sum(ext_counts[e] for e in _EXT_GROUPS["binary"])

            # Case A: Empty or only logs/configs/uninstaller remnants in an app-container folder
            if node.file_count == 0 or (
                log_ratio >= 0.65 and bin_count == 0
            ) or (summary["uninstaller_like"] and bin_count <= 1):
                node.safety = SafetyLevel.RESIDUAL
                node.is_residual = True
                node.category = "疑似卸载残留"
                node.annotation = (
                    f"疑似已卸载软件残留：未在系统已安装软件列表中找到【{node.name}】，"
                    f"目录仅剩空目录、日志或配置残片"
                )
                return

            # Case B: Contains binaries whose PE metadata is NOT registered in installed apps
            if pe_samples:
                sample = pe_samples[0]
                prod = sample.get("ProductName") or sample.get("FileDescription") or node.name
                comp = sample.get("CompanyName") or ""
                pe_label = f"{comp} / {prod}".strip(" /")
                # Double check against installed apps using PE product name
                if inventory.match_name(prod):
                    matched_pe_app = inventory.match_name(prod)
                    node.safety = SafetyLevel.PROTECTED
                    node.category = "已安装软件"
                    node.annotation = f"检测到程序【{matched_pe_app.name}】，已在系统安装列表中"
                    return
                node.safety = SafetyLevel.RESIDUAL
                node.is_residual = True
                node.category = "疑似残留/绿色软件"
                node.annotation = (
                    f"疑似已卸载软件残留或独立绿色版软件（检测到程序标识【{pe_label}】，"
                    f"未在系统安装注册表中找到，清理前请确认非绿色免安装工具）"
                )
                return

        if app_by_name:
            node.safety = SafetyLevel.CAUTION
            node.category = "关联软件目录"
            node.annotation = f"疑似与已安装软件【{app_by_name.name}】相关的数据或缓存目录（{suspected}）"
            return

        # Cache-like directory names anywhere on D:/E:
        low = node.name.lower()
        if any(tok == low or low.endswith(f"_{tok}") for tok in _SAFE_CLEAN_DIR_TOKENS):
            node.safety = SafetyLevel.SAFE
            node.category = "缓存/日志"
            node.annotation = "缓存或日志目录，通常可安全清理"
            return

        node.safety = SafetyLevel.CAUTION
        node.category = "个人/未知目录"
        node.annotation = suspected
    else:
        kb = lookup_known_path(node.path, node.name, False)
        if kb is not None:
            node.safety = kb.safety
            node.category = kb.category
            node.annotation = kb.annotation
            return

        _, ext = os.path.splitext(node.name.lower())
        if ext in _EXT_GROUPS["log_tmp"]:
            node.safety = SafetyLevel.SAFE
            node.category = "临时/日志文件"
            node.annotation = f"临时或日志文件（{ext}），可安全清理"
        elif ext in _EXT_GROUPS["binary"]:
            info = ""
            if not fast_bulk:
                pe = read_pe_version_info(node.path)
                prod = pe.get("ProductName") or pe.get("FileDescription") or ""
                comp = pe.get("CompanyName") or ""
                info = " - ".join(x for x in (comp, prod) if x)
            node.safety = SafetyLevel.CAUTION
            node.category = "程序文件"
            node.annotation = f"疑似程序组件（{info}）" if info else "可执行文件或动态库组件"
        else:
            node.safety = SafetyLevel.CAUTION
            node.category = "普通文件"
            node.annotation = f"文件类型 {ext or '未知'}，大小 {format_size(node.size)}"


def annotate_tree(
    root: ScanNode,
    mode: str,
    inventory: InstalledAppInventory,
    running_dirs: set[str],
    progress_cb=None,
    running_index: tuple[set[str], set[str]] | None = None,
    fast_bulk: bool = False,
) -> None:
    """Classify every node in the scanned tree top-down."""
    if running_index is None:
        running_index = build_running_process_index(running_dirs)
    fn = classify_deep_c_node if mode == "deep_c" else classify_other_drive_node
    stack = [root]
    processed = 0
    while stack:
        node = stack.pop()
        fn(node, inventory, running_dirs, running_index=running_index, fast_bulk=fast_bulk)
        processed += 1
        if progress_cb and processed % 5000 == 0:
            progress_cb({"phase": "analyzing", "analyzed": processed, "current_path": node.path})
        for child in node.children:
            stack.append(child)
