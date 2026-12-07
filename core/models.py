"""Data models and formatting helpers for PureClean."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Optional


class SafetyLevel(Enum):
    """Safety classification for scanned files and directories."""

    SAFE = "安全可清"
    CAUTION = "谨慎确认"
    PROTECTED = "不可清理"
    RESIDUAL = "疑似残留"


def format_size(num_bytes: int | float) -> str:
    """Format byte size into human-readable string."""
    size = float(max(0, num_bytes))
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024.0 or unit == "TB":
            if unit == "B":
                return f"{int(size)} B"
            if size >= 100:
                return f"{size:.1f} {unit}"
            return f"{size:.2f} {unit}"
        size /= 1024.0
    return f"{int(num_bytes)} B"


class ScanNode:
    """Memory-efficient tree node representing a scanned file or directory."""

    __slots__ = (
        "name",
        "path",
        "is_dir",
        "size",
        "file_count",
        "dir_count",
        "mtime",
        "parent",
        "children",
        "safety",
        "category",
        "annotation",
        "detail",
        "checked",
        "access_denied",
        "web_searched",
        "is_residual",
    )

    def __init__(
        self,
        name: str,
        path: str,
        is_dir: bool,
        size: int = 0,
        file_count: int = 0,
        dir_count: int = 0,
        mtime: float = 0.0,
        parent: Optional["ScanNode"] = None,
    ) -> None:
        self.name = name
        self.path = path
        self.is_dir = is_dir
        self.size = size
        self.file_count = file_count
        self.dir_count = dir_count
        self.mtime = mtime
        self.parent = parent
        self.children: list[ScanNode] = []
        self.safety = SafetyLevel.CAUTION
        self.category = ""
        self.annotation = ""
        self.detail = ""
        self.checked = False
        self.access_denied = False
        self.web_searched = False
        self.is_residual = False

    def is_checkable(self) -> bool:
        """Return whether the user is allowed to select this node for deletion."""
        return (
            not self.access_denied
            and self.safety != SafetyLevel.PROTECTED
            and self.parent is not None
        )


@dataclass
class LightCleanItem:
    """A single safe cache/temp target discovered in Light C: Clean."""

    name: str
    path: str
    size: int
    file_count: int
    category: str
    annotation: str
    is_recycle_bin: bool = False
    checked: bool = True


@dataclass
class LightCleanCategory:
    """A grouped category of safe C: items in Light Clean."""

    id: str
    title: str
    description: str
    impact_note: str
    items: list[LightCleanItem] = field(default_factory=list)
    checked: bool = True

    @property
    def total_size(self) -> int:
        return sum(item.size for item in self.items)

    @property
    def selected_size(self) -> int:
        return sum(item.size for item in self.items if item.checked)

    @property
    def total_files(self) -> int:
        return sum(item.file_count for item in self.items)


@dataclass
class CleanRecord:
    """Audit record for a single cleaned item."""

    timestamp: str
    path: str
    freed_bytes: int
    mode: str
    status: str
    note: str = ""


@dataclass
class CleanResult:
    """Summary returned after executing a cleanup job."""

    freed_bytes: int = 0
    deleted_count: int = 0
    skipped_protected: list[str] = field(default_factory=list)
    skipped_in_use: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    records: list[CleanRecord] = field(default_factory=list)
