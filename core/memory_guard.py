"""Memory usage monitoring, configurable policy scaling, and working-set trimming."""

from __future__ import annotations

import ctypes
import gc
from dataclasses import dataclass

import psutil


@dataclass(frozen=True)
class MemoryPolicy:
    """Derived runtime limits scaled from user's configured max memory cap."""

    max_memory_mb: int
    sqlite_cache_kb: int
    scan_batch_size: int
    tree_cache_limit: int


def get_process_memory_mb() -> float:
    """Return current process RSS memory usage in megabytes."""
    try:
        rss = psutil.Process().memory_info().rss
        return round(rss / (1024 * 1024), 1)
    except Exception:
        return 0.0


def compute_memory_policy(max_memory_mb: int) -> MemoryPolicy:
    """Compute bounded SQLite cache, batch flush size, and UI node cache size."""
    cap = int(max_memory_mb)
    if cap <= 0:
        return MemoryPolicy(
            max_memory_mb=0,
            sqlite_cache_kb=65536,
            scan_batch_size=10000,
            tree_cache_limit=80000,
        )

    cap = max(128, cap)
    # ~12% of cap for SQLite page cache, clamped between 8MB and 64MB
    sqlite_kb = min(65536, max(8192, int(cap * 1024 * 0.12)))

    if cap <= 256:
        batch_size = 2000
        tree_limit = 15000
    elif cap <= 512:
        batch_size = 4000
        tree_limit = 30000
    elif cap <= 1024:
        batch_size = 7000
        tree_limit = 50000
    else:
        batch_size = 10000
        tree_limit = 80000

    return MemoryPolicy(
        max_memory_mb=cap,
        sqlite_cache_kb=sqlite_kb,
        scan_batch_size=batch_size,
        tree_cache_limit=tree_limit,
    )


def trim_memory_if_needed(max_memory_mb: int, force: bool = False) -> bool:
    """Run GC and trim Windows working set when RSS approaches max_memory_mb."""
    if not force and max_memory_mb <= 0:
        return False
    current_mb = get_process_memory_mb()
    if not force and current_mb < max_memory_mb * 0.85:
        return False

    gc.collect()
    try:
        kernel32 = ctypes.windll.kernel32
        psapi = ctypes.windll.psapi
        handle = kernel32.GetCurrentProcess()
        psapi.EmptyWorkingSet(handle)
        return True
    except Exception:
        return False
