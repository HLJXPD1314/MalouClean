"""Zero-freeze lazy-loading Qt TreeModel backed directly by SnapshotReader (SQLite)."""

from __future__ import annotations

import os
from typing import Any, Optional

from PySide6.QtCore import QAbstractItemModel, QModelIndex, Qt, Signal
from PySide6.QtGui import QColor, QFont

from core.models import SafetyLevel, format_size
from core.snapshot_store import NodeRow, SnapshotReader


class _TreeItem:
    """Lightweight tree item holding a NodeRow and O(1) parent/row pointer."""

    __slots__ = (
        "row_data",
        "parent",
        "row_index",
        "children",
        "fetched_count",
        "total_children",
    )

    def __init__(
        self,
        row_data: NodeRow,
        parent: Optional["_TreeItem"] = None,
        row_index: int = 0,
    ) -> None:
        self.row_data = row_data
        self.parent = parent
        self.row_index = row_index
        self.children: list[_TreeItem] = []
        self.fetched_count = 0
        self.total_children = -1 if row_data.has_children else 0


class LazySnapshotTreeModel(QAbstractItemModel):
    """High-speed lazy QAbstractItemModel fetching 500-row chunks from SQLite on expand."""

    # IMPORTANT: Use `object` for byte count to avoid PySide6 32-bit signed int overflow (> 2GB)!
    selection_changed = Signal(int, object)  # (dedup_count, dedup_bytes)

    HEADERS = ["名称 / 目录", "大小", "占比", "安全等级", "用途与疑似分析标注"]
    FETCH_CHUNK = 500

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._reader: Optional[SnapshotReader] = None
        self._root_item: Optional[_TreeItem] = None
        self._root_size: int = 1
        self._flat_mode: bool = False
        self._flat_items: list[_TreeItem] = []
        self._checked: dict[int, dict] = {}

    def set_reader(self, reader: Optional[SnapshotReader]) -> None:
        self.beginResetModel()
        self._reader = reader
        self._flat_mode = False
        self._flat_items = []
        self._checked.clear()
        self._root_item = None
        self._root_size = 1

        if reader is not None:
            root_row = reader.get_root()
            if root_row is not None:
                self._root_size = max(1, root_row.size)
                self._root_item = _TreeItem(root_row, parent=None, row_index=0)
                self._root_item.total_children = reader.count_children(root_row.id)
                initial = reader.get_children(root_row.id, offset=0, limit=self.FETCH_CHUNK)
                for idx, r in enumerate(initial):
                    self._root_item.children.append(_TreeItem(r, parent=self._root_item, row_index=idx))
                self._root_item.fetched_count = len(initial)
        self.endResetModel()
        self._emit_selection_stats()

    def set_flat_rows(self, rows: list[NodeRow]) -> None:
        """Display pre-queried flat SQLite filter/search results instantaneously."""
        self.beginResetModel()
        self._flat_mode = True
        self._flat_items = [_TreeItem(r, parent=None, row_index=idx) for idx, r in enumerate(rows)]
        for it in self._flat_items:
            it.total_children = 0
        self.endResetModel()

    def restore_tree_mode(self) -> None:
        """Switch back from flat search mode to full lazy tree mode without re-querying DB."""
        if not self._flat_mode:
            return
        self.beginResetModel()
        self._flat_mode = False
        self._flat_items = []
        self.endResetModel()

    def reader(self) -> Optional[SnapshotReader]:
        return self._reader

    def root_row(self) -> Optional[NodeRow]:
        return self._root_item.row_data if self._root_item else None

    def row_from_index(self, index: QModelIndex) -> Optional[NodeRow]:
        if index.isValid():
            item: _TreeItem = index.internalPointer()
            return item.row_data
        return self.root_row()

    def _item_from_parent(self, parent: QModelIndex) -> Optional[_TreeItem]:
        if not parent.isValid():
            return self._root_item
        return parent.internalPointer()

    def rowCount(self, parent: QModelIndex = QModelIndex()) -> int:
        if parent.column() > 0:
            return 0
        if self._flat_mode:
            return 0 if parent.isValid() else len(self._flat_items)
        if self._root_item is None:
            return 0
        item = self._item_from_parent(parent)
        return len(item.children) if item else 0

    def columnCount(self, parent: QModelIndex = QModelIndex()) -> int:
        return len(self.HEADERS)

    def hasChildren(self, parent: QModelIndex = QModelIndex()) -> bool:
        if self._flat_mode:
            return False if parent.isValid() else len(self._flat_items) > 0
        if self._root_item is None:
            return False
        if not parent.isValid():
            return self._root_item.total_children > 0
        item: _TreeItem = parent.internalPointer()
        return item.row_data.has_children

    def canFetchMore(self, parent: QModelIndex) -> bool:
        if self._flat_mode or self._reader is None or self._root_item is None:
            return False
        item = self._item_from_parent(parent)
        if item is None:
            return False
        if item.total_children == -1:
            return item.row_data.has_children
        return item.fetched_count < item.total_children

    def fetchMore(self, parent: QModelIndex) -> None:
        if self._flat_mode or self._reader is None or self._root_item is None:
            return
        item = self._item_from_parent(parent)
        if item is None:
            return
        if item.total_children == -1:
            item.total_children = self._reader.count_children(item.row_data.id)
        remaining = item.total_children - item.fetched_count
        if remaining <= 0:
            return
        batch = self._reader.get_children(
            item.row_data.id,
            offset=item.fetched_count,
            limit=min(self.FETCH_CHUNK, remaining),
        )
        if not batch:
            item.total_children = item.fetched_count
            return

        start = len(item.children)
        end = start + len(batch) - 1
        self.beginInsertRows(parent, start, end)
        for offset_i, r in enumerate(batch):
            item.children.append(_TreeItem(r, parent=item, row_index=start + offset_i))
        item.fetched_count += len(batch)
        self.endInsertRows()

    def index(self, row: int, column: int, parent: QModelIndex = QModelIndex()) -> QModelIndex:
        if not self.hasIndex(row, column, parent):
            return QModelIndex()
        if self._flat_mode:
            if not parent.isValid() and 0 <= row < len(self._flat_items):
                return self.createIndex(row, column, self._flat_items[row])
            return QModelIndex()
        item = self._item_from_parent(parent)
        if item and 0 <= row < len(item.children):
            return self.createIndex(row, column, item.children[row])
        return QModelIndex()

    def parent(self, index: QModelIndex) -> QModelIndex:
        if not index.isValid() or self._flat_mode:
            return QModelIndex()
        item: _TreeItem = index.internalPointer()
        p_item = item.parent
        if p_item is None or p_item is self._root_item:
            return QModelIndex()
        return self.createIndex(p_item.row_index, 0, p_item)

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.DisplayRole) -> Any:
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            if 0 <= section < len(self.HEADERS):
                return self.HEADERS[section]
        return None

    def flags(self, index: QModelIndex) -> Qt.ItemFlags:
        if not index.isValid():
            return Qt.NoItemFlags
        base = Qt.ItemIsEnabled | Qt.ItemIsSelectable
        if index.column() == 0:
            item: _TreeItem = index.internalPointer()
            if item.row_data.is_checkable():
                base |= Qt.ItemIsUserCheckable
        return base

    def data(self, index: QModelIndex, role: int = Qt.DisplayRole) -> Any:
        if not index.isValid():
            return None
        item: _TreeItem = index.internalPointer()
        node = item.row_data
        col = index.column()

        if role == Qt.DisplayRole:
            if col == 0:
                prefix = "📁 " if node.is_dir else "📄 "
                if self._flat_mode:
                    return f"{prefix}{node.name}  ({node.path})"
                return f"{prefix}{node.name}"
            if col == 1:
                return format_size(node.size)
            if col == 2:
                pct = (node.size * 100.0) / self._root_size
                return f"{pct:.1f}%" if pct >= 0.1 else ("<0.1%" if node.size > 0 else "0%")
            if col == 3:
                if node.access_denied:
                    return "● 系统受限"
                if node.safety == SafetyLevel.SAFE:
                    return "○ 安全可清"
                if node.safety == SafetyLevel.RESIDUAL:
                    return "◐ 疑似残留"
                if node.safety == SafetyLevel.CAUTION:
                    return "◑ 谨慎确认"
                return "● 不可清理"
            if col == 4:
                return node.annotation or node.category

        elif role == Qt.ToolTipRole:
            return (
                f"路径：{node.path}\n大小：{format_size(node.size)}\n"
                f"分类：{node.safety.value}\n说明：{node.annotation}"
            )

        elif role == Qt.CheckStateRole and col == 0 and node.is_checkable():
            return Qt.Checked if node.id in self._checked else Qt.Unchecked

        elif role == Qt.TextAlignmentRole:
            if col in (1, 2):
                return Qt.AlignRight | Qt.AlignVCenter
            if col == 3:
                return Qt.AlignCenter

        elif role == Qt.ForegroundRole:
            if node.safety == SafetyLevel.PROTECTED or node.access_denied:
                return QColor("#888888")

        elif role == Qt.FontRole and col == 3:
            f = QFont()
            if node.safety in (SafetyLevel.SAFE, SafetyLevel.RESIDUAL):
                f.setBold(True)
            return f

        return None

    def setData(self, index: QModelIndex, value: Any, role: int = Qt.EditRole) -> bool:
        if not index.isValid() or index.column() != 0 or role != Qt.CheckStateRole:
            return False
        item: _TreeItem = index.internalPointer()
        node = item.row_data
        if not node.is_checkable():
            return False

        checked = Qt.CheckState(value) == Qt.Checked
        if checked:
            self._checked[node.id] = {
                "id": node.id,
                "path": node.path,
                "size": node.size,
                "is_dir": node.is_dir,
                "safety": node.safety.value,
            }
        else:
            self._checked.pop(node.id, None)

        # O(1) single-row update - zero layoutChanged, zero lag!
        self.dataChanged.emit(index, index, [Qt.CheckStateRole])
        self._emit_selection_stats()
        return True

    def select_all_safe(self) -> None:
        self.select_safe_with_min_bytes(0)

    def select_safe_with_min_bytes(self, min_bytes: int = 0) -> None:
        if self._reader is None:
            return
        safe_rows = self._reader.get_safe_nodes(min_bytes=min_bytes, limit=1000)
        self._checked.clear()
        for r in safe_rows:
            if r.is_checkable():
                self._checked[r.id] = {
                    "id": r.id,
                    "path": r.path,
                    "size": r.size,
                    "is_dir": r.is_dir,
                    "safety": r.safety.value,
                }
        self._emit_visible_check_refresh()
        self._emit_selection_stats()

    def clear_all_checks(self) -> None:
        if not self._checked:
            return
        self._checked.clear()
        self._emit_visible_check_refresh()
        self._emit_selection_stats()

    def _emit_visible_check_refresh(self) -> None:
        rows = self.rowCount()
        if rows > 0:
            self.dataChanged.emit(self.index(0, 0), self.index(rows - 1, 0), [Qt.CheckStateRole])

    def refresh_row(self, index: QModelIndex, updated_row: NodeRow) -> None:
        if index.isValid():
            item: _TreeItem = index.internalPointer()
            item.row_data = updated_row
            self.dataChanged.emit(
                self.index(index.row(), 0, index.parent()),
                self.index(index.row(), self.columnCount() - 1, index.parent()),
            )

    def get_checked_items(self) -> list[dict]:
        """Deduplicate nested parent/child selections in O(M log M) where M = checked count."""
        if not self._checked:
            return []
        raw = sorted(self._checked.values(), key=lambda x: len(x["path"]))
        kept: list[dict] = []
        kept_prefixes: list[str] = []
        for it in raw:
            p = os.path.normpath(it["path"]).lower()
            if any(p == kp or p.startswith(kp + "\\") for kp in kept_prefixes):
                continue
            kept.append(it)
            if it["is_dir"]:
                kept_prefixes.append(p.rstrip("\\"))
        return kept

    def _emit_selection_stats(self) -> None:
        items = self.get_checked_items()
        total_bytes = sum(i["size"] for i in items)
        self.selection_changed.emit(len(items), total_bytes)
