"""Persistent SQLite snapshot engine for zero-freeze lazy tree browsing & instant reload."""

from __future__ import annotations

import os
import re
import sqlite3
import threading
import time
from datetime import datetime
from typing import Optional

from core.memory_guard import compute_memory_policy
from core.models import SafetyLevel
from core.web_lookup import get_app_data_dir

_SAFETY_BY_VALUE = {lvl.value: lvl for lvl in SafetyLevel}


class NodeRow:
    """Lightweight immutable-ish row object fetched from SQLite on demand."""

    __slots__ = (
        "id",
        "parent_id",
        "name",
        "path",
        "is_dir",
        "size",
        "file_count",
        "dir_count",
        "mtime",
        "safety",
        "category",
        "annotation",
        "detail",
        "access_denied",
        "web_searched",
        "is_residual",
        "has_children",
    )

    def __init__(
        self,
        id: int,
        parent_id: Optional[int],
        name: str,
        path: str,
        is_dir: bool,
        size: int,
        file_count: int,
        dir_count: int,
        mtime: float,
        safety: SafetyLevel,
        category: str,
        annotation: str,
        detail: str,
        access_denied: bool,
        web_searched: bool,
        is_residual: bool,
        has_children: bool,
    ) -> None:
        self.id = id
        self.parent_id = parent_id
        self.name = name
        self.path = path
        self.is_dir = is_dir
        self.size = size
        self.file_count = file_count
        self.dir_count = dir_count
        self.mtime = mtime
        self.safety = safety
        self.category = category
        self.annotation = annotation
        self.detail = detail
        self.access_denied = access_denied
        self.web_searched = web_searched
        self.is_residual = is_residual
        self.has_children = has_children

    def is_checkable(self) -> bool:
        return (
            not self.access_denied
            and self.safety != SafetyLevel.PROTECTED
            and self.parent_id is not None
        )


def snapshots_dir() -> str:
    path = os.path.join(get_app_data_dir(), "snapshots")
    os.makedirs(path, exist_ok=True)
    return path


def make_snapshot_path(mode: str, root_path: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9\u4e00-\u9fff]+", "_", root_path.strip(":\\/")) or "drive"
    slug = slug[:24]
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(snapshots_dir(), f"snap_{mode}_{slug}_{ts}.db")


def init_snapshot_db(db_path: str, max_memory_mb: int = 512) -> sqlite3.Connection:
    """Create a fresh SQLite snapshot DB tuned to the configured memory policy."""
    os.makedirs(os.path.dirname(db_path), exist_ok=True)
    for suf in ("", "-wal", "-shm"):
        p = db_path + suf
        if os.path.exists(p):
            try:
                os.remove(p)
            except OSError:
                pass

    policy = compute_memory_policy(max_memory_mb)
    conn = sqlite3.connect(db_path, check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=NORMAL")
    conn.execute("PRAGMA temp_store=FILE")
    conn.execute(f"PRAGMA cache_size=-{policy.sqlite_cache_kb}")
    conn.execute(
        """
        CREATE TABLE meta (
            k TEXT PRIMARY KEY,
            v TEXT NOT NULL
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE nodes (
            id INTEGER PRIMARY KEY,
            parent_id INTEGER,
            name TEXT NOT NULL,
            path TEXT NOT NULL,
            is_dir INTEGER NOT NULL,
            size INTEGER NOT NULL,
            file_count INTEGER NOT NULL,
            dir_count INTEGER NOT NULL,
            mtime REAL NOT NULL,
            safety TEXT NOT NULL,
            category TEXT NOT NULL,
            annotation TEXT NOT NULL,
            detail TEXT NOT NULL,
            access_denied INTEGER NOT NULL,
            web_searched INTEGER NOT NULL,
            is_residual INTEGER NOT NULL,
            has_children INTEGER NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def create_snapshot_indexes(conn: sqlite3.Connection) -> None:
    """Create indexes after bulk inserts for maximum insert throughput."""
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_parent_size ON nodes(parent_id, size DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_safety_size ON nodes(safety, size DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_residual_size ON nodes(is_residual, size DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_size_desc ON nodes(size DESC)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_name ON nodes(name)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_nodes_path ON nodes(path)")
    conn.commit()


def _row_to_node(r: tuple) -> NodeRow:
    return NodeRow(
        id=r[0],
        parent_id=r[1],
        name=r[2],
        path=r[3],
        is_dir=bool(r[4]),
        size=int(r[5]),
        file_count=int(r[6]),
        dir_count=int(r[7]),
        mtime=float(r[8]),
        safety=_SAFETY_BY_VALUE.get(r[9], SafetyLevel.CAUTION),
        category=r[10],
        annotation=r[11],
        detail=r[12],
        access_denied=bool(r[13]),
        web_searched=bool(r[14]),
        is_residual=bool(r[15]),
        has_children=bool(r[16]),
    )


_NODE_COLS = (
    "id, parent_id, name, path, is_dir, size, file_count, dir_count, mtime, "
    "safety, category, annotation, detail, access_denied, web_searched, is_residual, has_children"
)


class SnapshotReader:
    """Thread-safe reader/updater for a persisted scan snapshot DB."""

    def __init__(self, db_path: str, max_memory_mb: int = 512) -> None:
        self.db_path = db_path
        self._lock = threading.RLock()
        policy = compute_memory_policy(max_memory_mb)
        self._conn = sqlite3.connect(db_path, check_same_thread=False)
        self._conn.execute("PRAGMA temp_store=FILE")
        self._conn.execute(f"PRAGMA cache_size=-{policy.sqlite_cache_kb}")
        self._meta_cache: Optional[dict[str, str]] = None
        self._root_size_cache: Optional[int] = None

    def close(self) -> None:
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                except Exception:
                    pass
                try:
                    self._conn.close()
                except Exception:
                    pass
                self._conn = None  # type: ignore[assignment]

    def get_meta(self) -> dict[str, str]:
        with self._lock:
            if self._conn is None:
                return {}
            if self._meta_cache is not None:
                return dict(self._meta_cache)
            rows = self._conn.execute("SELECT k, v FROM meta").fetchall()
            self._meta_cache = {k: v for k, v in rows}
            return dict(self._meta_cache)

    def get_root(self) -> Optional[NodeRow]:
        with self._lock:
            if self._conn is None:
                return None
            row = self._conn.execute(
                f"SELECT {_NODE_COLS} FROM nodes WHERE parent_id IS NULL LIMIT 1"
            ).fetchone()
            if row is None:
                return None
            node = _row_to_node(row)
            self._root_size_cache = max(1, node.size)
            return node

    def get_root_size(self) -> int:
        if self._root_size_cache is not None:
            return self._root_size_cache
        root = self.get_root()
        return max(1, root.size) if root else 1

    def get_node(self, node_id: int) -> Optional[NodeRow]:
        with self._lock:
            if self._conn is None:
                return None
            row = self._conn.execute(
                f"SELECT {_NODE_COLS} FROM nodes WHERE id = ?", (node_id,)
            ).fetchone()
            return _row_to_node(row) if row else None

    def count_children(self, parent_id: int) -> int:
        with self._lock:
            if self._conn is None:
                return 0
            row = self._conn.execute(
                "SELECT COUNT(*) FROM nodes WHERE parent_id = ?", (parent_id,)
            ).fetchone()
            return int(row[0]) if row else 0

    def get_children(self, parent_id: int, offset: int = 0, limit: int = 500) -> list[NodeRow]:
        with self._lock:
            if self._conn is None:
                return []
            rows = self._conn.execute(
                f"SELECT {_NODE_COLS} FROM nodes WHERE parent_id = ? ORDER BY size DESC LIMIT ? OFFSET ?",
                (parent_id, limit, offset),
            ).fetchall()
            return [_row_to_node(r) for r in rows]

    def query_filtered(self, filter_mode: str, keyword: str = "", limit: int = 2000) -> list[NodeRow]:
        """Run indexed SQLite filter/search query and return ranked NodeRows."""
        clauses = ["parent_id IS NOT NULL"]
        params: list = []

        if filter_mode == "safe":
            clauses.append("safety = ?")
            params.append(SafetyLevel.SAFE.value)
        elif filter_mode == "caution":
            clauses.append("safety = ?")
            params.append(SafetyLevel.CAUTION.value)
        elif filter_mode == "protected":
            clauses.append("(safety = ? OR access_denied = 1)")
            params.append(SafetyLevel.PROTECTED.value)
        elif filter_mode == "residual":
            clauses.append("(safety = ? OR is_residual = 1)")
            params.append(SafetyLevel.RESIDUAL.value)
        elif filter_mode == "large50":
            clauses.append("size >= ?")
            params.append(50 * 1024 * 1024)
        elif filter_mode == "large100":
            clauses.append("size >= ?")
            params.append(100 * 1024 * 1024)
        elif filter_mode == "large500":
            clauses.append("size >= ?")
            params.append(500 * 1024 * 1024)
        elif filter_mode == "large1g":
            clauses.append("size >= ?")
            params.append(1024 * 1024 * 1024)
        elif filter_mode == "large2g":
            clauses.append("size >= ?")
            params.append(2 * 1024 * 1024 * 1024)
        elif filter_mode == "unknown":
            clauses.append("(category LIKE '%未知%' OR annotation LIKE '%疑似%')")

        kw = keyword.strip()
        if kw:
            like = f"%{kw}%"
            clauses.append("(name LIKE ? OR path LIKE ? OR annotation LIKE ? OR category LIKE ?)")
            params.extend([like, like, like, like])

        where_sql = " AND ".join(clauses)
        sql = f"SELECT {_NODE_COLS} FROM nodes WHERE {where_sql} ORDER BY size DESC LIMIT ?"
        params.append(limit)
        with self._lock:
            if self._conn is None:
                return []
            rows = self._conn.execute(sql, params).fetchall()
            return [_row_to_node(r) for r in rows]

    def get_safe_nodes(self, min_bytes: int = 0, limit: int = 1000) -> list[NodeRow]:
        """Return non-protected SAFE nodes (>= min_bytes) ordered by size."""
        with self._lock:
            if self._conn is None:
                return []
            rows = self._conn.execute(
                f"SELECT {_NODE_COLS} FROM nodes WHERE parent_id IS NOT NULL AND access_denied = 0 "
                f"AND safety = ? AND size >= ? ORDER BY size DESC LIMIT ?",
                (SafetyLevel.SAFE.value, int(min_bytes), limit),
            ).fetchall()
            return [_row_to_node(r) for r in rows]

    def get_top_large_files(self, min_bytes: int = 100 * 1024 * 1024, limit: int = 500) -> list[NodeRow]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_NODE_COLS} FROM nodes WHERE is_dir = 0 AND size >= ? ORDER BY size DESC LIMIT ?",
                (min_bytes, limit),
            ).fetchall()
            return [_row_to_node(r) for r in rows]

    def get_web_lookup_candidates(self, limit: int = 20) -> list[NodeRow]:
        with self._lock:
            rows = self._conn.execute(
                f"SELECT {_NODE_COLS} FROM nodes WHERE parent_id IS NOT NULL AND is_dir = 1 "
                f"AND web_searched = 0 AND access_denied = 0 AND safety != ? "
                f"AND (is_residual = 1 OR category LIKE '%未知%' OR safety = ?) "
                f"ORDER BY size DESC LIMIT ?",
                (SafetyLevel.PROTECTED.value, SafetyLevel.CAUTION.value, limit),
            ).fetchall()
            return [_row_to_node(r) for r in rows]

    def update_annotation(self, node_id: int, annotation: str, detail: str, web_searched: bool = True) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE nodes SET annotation = ?, detail = ?, web_searched = ? WHERE id = ?",
                (annotation, detail, 1 if web_searched else 0, node_id),
            )
            self._conn.commit()

    def delete_paths(self, paths: list[str]) -> int:
        """Remove cleaned paths (and their descendants) from snapshot DB after deletion."""
        if not paths:
            return 0
        removed = 0
        with self._lock:
            for p in paths:
                norm_p = os.path.normpath(p)
                prefix = norm_p if norm_p.endswith("\\") else norm_p + "\\"
                cur = self._conn.execute(
                    "DELETE FROM nodes WHERE path = ? OR path LIKE ?",
                    (norm_p, prefix + "%"),
                )
                removed += cur.rowcount or 0
            # Recompute root size roughly from remaining top-level children
            row = self._conn.execute(
                "SELECT COALESCE(SUM(size), 0) FROM nodes WHERE parent_id = (SELECT id FROM nodes WHERE parent_id IS NULL LIMIT 1)"
            ).fetchone()
            if row:
                new_sz = int(row[0])
                self._conn.execute("UPDATE nodes SET size = ? WHERE parent_id IS NULL", (new_sz,))
                self._conn.execute("INSERT OR REPLACE INTO meta(k, v) VALUES('total_bytes', ?)", (str(new_sz),))
                self._root_size_cache = max(1, new_sz)
                self._meta_cache = None
            self._conn.commit()
        return removed


def list_snapshots(mode: Optional[str] = None) -> list[dict]:
    """Return metadata for all saved snapshots (newest first)."""
    sdir = snapshots_dir()
    items: list[dict] = []
    for fname in os.listdir(sdir):
        if not fname.endswith(".db"):
            continue
        fp = os.path.join(sdir, fname)
        try:
            conn = sqlite3.connect(f"file:{fp}?mode=ro", uri=True)
            rows = conn.execute("SELECT k, v FROM meta").fetchall()
            conn.close()
            meta = {k: v for k, v in rows}
            if mode and meta.get("mode") != mode:
                continue
            meta["db_path"] = fp
            meta["db_size"] = os.path.getsize(fp)
            items.append(meta)
        except Exception:
            continue
    items.sort(key=lambda m: float(m.get("created_ts", 0)), reverse=True)
    return items


def get_latest_snapshot(mode: str, root_path: Optional[str] = None) -> Optional[dict]:
    snaps = list_snapshots(mode=mode)
    if root_path:
        norm = os.path.normpath(root_path).lower()
        for s in snaps:
            if os.path.normpath(s.get("root_path", "")).lower() == norm:
                return s
    return snaps[0] if snaps else None


def delete_snapshot(db_path: str) -> bool:
    ok = True
    for suf in ("", "-wal", "-shm"):
        p = db_path + suf
        if os.path.exists(p):
            for _ in range(3):
                try:
                    os.remove(p)
                    break
                except OSError:
                    time.sleep(0.05)
            if os.path.exists(p):
                ok = False
    return ok


def clear_all_snapshots() -> int:
    count = 0
    for s in list_snapshots():
        if delete_snapshot(s["db_path"]):
            count += 1
    return count
