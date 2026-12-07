"""Automated unit and integration tests for PureClean core engine (sandbox-only)."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
import unittest
from unittest.mock import patch

from core.analyzer import classify_other_drive_node
from core.cleaner import clean_items, load_clean_history
from core.crash_guard import safe_format_mtime
from core.extra_tools import scan_duplicate_files, scan_empty_folders, scan_large_files
from core.installed_apps import InstalledAppInventory
from core.memory_guard import compute_memory_policy
from core.models import SafetyLevel, ScanNode
from core.paths import set_data_dir
from core.safety import is_hard_protected
from core.scanner import scan_full_tree, scan_light_c, scan_to_snapshot
from core.snapshot_store import SnapshotReader, delete_snapshot
from core.system_slimmer import get_windows_system_info, scan_windows_junk
from core.web_lookup import clear_web_cache, lookup_online
from core.win_update import get_windows_update_status


class TestPureCleanCore(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_root = tempfile.mkdtemp(prefix="pureclean_test_")

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp_root, ignore_errors=True)

    def test_hard_protected_guardrails(self) -> None:
        protected_targets = [
            "C:\\",
            "D:\\",
            "C:\\Windows\\System32",
            "C:\\Windows\\WinSxS\\amd64_test",
            "C:\\pagefile.sys",
            "C:\\hiberfil.sys",
            os.path.join(os.environ.get("USERPROFILE", "C:\\Users\\Test"), "Documents"),
            os.path.join(os.environ.get("USERPROFILE", "C:\\Users\\Test"), ".ssh"),
        ]
        for p in protected_targets:
            flag, reason = is_hard_protected(p)
            self.assertTrue(flag, f"Expected hard protection for {p}, got {reason}")

        # Whitelisted safe subtrees under C:\Windows must NOT be blocked
        safe_targets = [
            "C:\\Windows\\Temp\\some_tmp_file.tmp",
            "C:\\Windows\\SoftwareDistribution\\Download\\abc.cab",
            "C:\\Windows\\Minidump\\crash.dmp",
        ]
        for p in safe_targets:
            flag, reason = is_hard_protected(p)
            self.assertFalse(flag, f"Expected safe whitelist for {p}, blocked by {reason}")

        # clean_items must refuse protected paths
        res = clean_items([{"path": "C:\\Windows\\System32", "size": 100}], use_recycle_bin=False)
        self.assertEqual(res.deleted_count, 0)
        self.assertEqual(len(res.skipped_protected), 1)

    def test_full_tree_scanner_rollup_and_symlink_skip(self) -> None:
        sub_a = os.path.join(self.tmp_root, "Alpha")
        sub_b = os.path.join(self.tmp_root, "Beta")
        os.makedirs(sub_a)
        os.makedirs(sub_b)

        with open(os.path.join(sub_a, "big.bin"), "wb") as f:
            f.write(b"x" * 2048)
        with open(os.path.join(sub_b, "small.log"), "wb") as f:
            f.write(b"y" * 256)

        # Optional symlink/junction test (skip gracefully if privileges prohibit symlink)
        link_path = os.path.join(sub_b, "loop_link")
        try:
            os.symlink(self.tmp_root, link_path, target_is_directory=True)
        except OSError:
            pass

        root, stats = scan_full_tree(self.tmp_root, mode="other_drive")
        self.assertEqual(root.size, 2048 + 256)
        self.assertEqual(root.file_count, 2)
        self.assertGreaterEqual(len(root.children), 2)
        # Sorted descending by size
        self.assertEqual(root.children[0].name, "Alpha")
        self.assertEqual(root.children[0].size, 2048)
        self.assertFalse(stats["cancelled"])

    def test_other_drive_residual_and_suspected_purpose(self) -> None:
        # Build mock D:\Software\<AppName> structure
        soft_dir = os.path.join(self.tmp_root, "Software")
        empty_app = os.path.join(soft_dir, "UninstalledGhostApp_9988")
        log_app = os.path.join(soft_dir, "RemovedToolLogs_7766")
        media_dir = os.path.join(self.tmp_root, "MyClips")
        proj_dir = os.path.join(self.tmp_root, "DevRepo")

        os.makedirs(empty_app)
        os.makedirs(log_app)
        os.makedirs(media_dir)
        os.makedirs(os.path.join(proj_dir, ".git"))

        with open(os.path.join(log_app, "app.log"), "w", encoding="utf-8") as f:
            f.write("log line\n")
        with open(os.path.join(media_dir, "clip1.mp4"), "wb") as f:
            f.write(b"0" * 1024)
        with open(os.path.join(media_dir, "clip2.mp4"), "wb") as f:
            f.write(b"0" * 1024)
        with open(os.path.join(proj_dir, "pyproject.toml"), "w", encoding="utf-8") as f:
            f.write("[project]\nname='demo'\n")

        # tempfile.mkdtemp() lives under C:\...\AppData\Local\Temp, which C: knowledge base
        # marks as SAFE Temp. Clear _EXACT_RULES here to simulate scanning a non-Temp D:\ drive.
        with patch("core.knowledge_base._EXACT_RULES", []):
            root, _ = scan_full_tree(self.tmp_root, mode="other_drive")
        inv = InstalledAppInventory()
        by_name = {c.name: c for c in root.children}

        # Software child inspection
        soft_node = by_name["Software"]
        soft_children = {c.name: c for c in soft_node.children}
        self.assertEqual(soft_children["UninstalledGhostApp_9988"].safety, SafetyLevel.RESIDUAL)
        self.assertIn("残留", soft_children["UninstalledGhostApp_9988"].annotation)

        self.assertEqual(soft_children["RemovedToolLogs_7766"].safety, SafetyLevel.RESIDUAL)
        self.assertIn("残留", soft_children["RemovedToolLogs_7766"].annotation)

        # Media and Git project suspected purpose
        self.assertIn("影音", by_name["MyClips"].annotation)
        self.assertIn("代码开发项目", by_name["DevRepo"].annotation)

        # Verify empty_app classified directly too
        with patch("core.knowledge_base._EXACT_RULES", []):
            classify_other_drive_node(soft_children["UninstalledGhostApp_9988"], inv, set())
        self.assertTrue(soft_children["UninstalledGhostApp_9988"].is_residual)

    def test_cleaner_deletes_sandbox_files_and_logs(self) -> None:
        target_dir = os.path.join(self.tmp_root, "CleanTarget")
        os.makedirs(target_dir)
        f1 = os.path.join(target_dir, "a.tmp")
        with open(f1, "wb") as f:
            f.write(b"z" * 512)

        res = clean_items([{"path": target_dir, "size": 512}], use_recycle_bin=False)
        self.assertEqual(res.freed_bytes, 512)
        self.assertGreaterEqual(res.deleted_count, 1)
        self.assertFalse(os.path.exists(target_dir))

        hist = load_clean_history(limit=20)
        self.assertTrue(any(row.get("path") == target_dir for row in hist))

    def test_light_c_scan_runs_safely(self) -> None:
        cats = scan_light_c()
        self.assertIsInstance(cats, list)
        for cat in cats:
            self.assertTrue(cat.title)
            self.assertTrue(cat.impact_note)

    def test_web_lookup_offline_fallback_and_cache(self) -> None:
        clear_web_cache()
        with patch("core.web_lookup._search_bing", side_effect=RuntimeError("offline")), \
             patch("core.web_lookup._search_ddg", side_effect=RuntimeError("offline")):
            res = lookup_online("UnknownTempFolderXYZ", is_dir=True)
            self.assertEqual(res["source"], "offline_or_blocked")
            self.assertIn("离线", res["summary"])

    def test_memory_policy_calculation(self) -> None:
        p256 = compute_memory_policy(256)
        p512 = compute_memory_policy(512)
        p1024 = compute_memory_policy(1024)
        punlimited = compute_memory_policy(0)

        self.assertLess(p256.sqlite_cache_kb, p512.sqlite_cache_kb)
        self.assertLessEqual(p1024.sqlite_cache_kb, 65536)
        self.assertGreater(punlimited.scan_batch_size, p256.scan_batch_size)

    def test_sqlite_snapshot_lazy_and_scale(self) -> None:
        # Build 5,000-file sandbox across 25 subdirectories
        for d in range(25):
            sub = os.path.join(self.tmp_root, f"Folder_{d:02d}")
            os.makedirs(sub)
            for f in range(200):
                fp = os.path.join(sub, f"item_{f:03d}.log")
                with open(fp, "wb") as fh:
                    fh.write(b"a" * 64)

        db_path, meta = scan_to_snapshot(self.tmp_root, mode="other_drive", max_memory_mb=256, max_workers=4)
        try:
            self.assertTrue(os.path.isfile(db_path))
            self.assertEqual(int(meta["files"]), 5000)

            reader = SnapshotReader(db_path, max_memory_mb=256)
            try:
                root = reader.get_root()
                self.assertIsNotNone(root)
                self.assertEqual(root.size, 5000 * 64)

                t0 = time.perf_counter()
                top_children = reader.get_children(root.id, offset=0, limit=500)
                self.assertEqual(len(top_children), 25)
                hits = reader.query_filtered("safe", "item_001", limit=100)
                self.assertGreaterEqual(len(hits), 25)
                elapsed_ms = (time.perf_counter() - t0) * 1000
                self.assertLess(elapsed_ms, 500)

                # Test delete_paths updates snapshot
                removed = reader.delete_paths([top_children[0].path])
                self.assertGreaterEqual(removed, 200)
            finally:
                reader.close()
        finally:
            delete_snapshot(db_path)

    def test_duplicate_large_empty_tools(self) -> None:
        # 2 duplicate files, 1 unique large-ish file, 1 empty folder
        empty_dir = os.path.join(self.tmp_root, "EmptyDir_Test")
        os.makedirs(empty_dir)

        dup_a = os.path.join(self.tmp_root, "dup_a.bin")
        dup_b = os.path.join(self.tmp_root, "dup_b.bin")
        big_c = os.path.join(self.tmp_root, "big_c.iso")
        payload = os.urandom(128 * 1024)
        with open(dup_a, "wb") as f:
            f.write(payload)
        with open(dup_b, "wb") as f:
            f.write(payload)
        with open(big_c, "wb") as f:
            f.write(b"Z" * (256 * 1024))

        groups = scan_duplicate_files(self.tmp_root, min_bytes=64 * 1024)
        self.assertEqual(len(groups), 1)
        self.assertEqual(len(groups[0]["files"]), 2)
        self.assertTrue(groups[0]["files"][0]["keep_recommended"])
        self.assertFalse(groups[0]["files"][1]["keep_recommended"])

        large_res = scan_large_files(self.tmp_root, min_bytes=200 * 1024, prefer_snapshot=False)
        self.assertEqual(len(large_res["items"]), 1)
        self.assertEqual(large_res["items"][0]["name"], "big_c.iso")

        empties = scan_empty_folders(self.tmp_root)
        self.assertTrue(any(e["path"] == empty_dir for e in empties))

    def test_large_selection_no_overflow_and_size_tiers(self) -> None:
        from PySide6.QtCore import Qt
        from PySide6.QtWidgets import QApplication
        from core.snapshot_store import create_snapshot_indexes, init_snapshot_db
        from ui.tree_model import LazySnapshotTreeModel

        app = QApplication.instance() or QApplication([])
        db_path = os.path.join(self.tmp_root, "big_sel.db")
        conn = init_snapshot_db(db_path, max_memory_mb=256)
        rows = [
            (1, None, "C:\\", "C:\\", 1, 6 * 1024**3, 3, 0, 0.0, SafetyLevel.PROTECTED.value, "根", "", "", 0, 0, 0, 1),
            (2, 1, "cache_3g.tmp", "C:\\cache_3g.tmp", 0, 3 * 1024**3, 1, 0, 0.0, SafetyLevel.SAFE.value, "缓存", "大缓存", "", 0, 0, 0, 0),
            (3, 1, "cache_800m.tmp", "C:\\cache_800m.tmp", 0, 800 * 1024**2, 1, 0, 0.0, SafetyLevel.SAFE.value, "缓存", "中缓存", "", 0, 0, 0, 0),
            (4, 1, "cache_50m.tmp", "C:\\cache_50m.tmp", 0, 50 * 1024**2, 1, 0, 0.0, SafetyLevel.SAFE.value, "缓存", "小缓存", "", 0, 0, 0, 0),
        ]
        conn.executemany("INSERT INTO nodes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", rows)
        create_snapshot_indexes(conn)
        conn.close()

        reader = SnapshotReader(db_path)
        model = LazySnapshotTreeModel()
        observed: list[tuple[int, int]] = []
        model.selection_changed.connect(lambda cnt, bts: observed.append((cnt, bts)))
        model.set_reader(reader)

        # Select >2GB item manually - must not raise 32-bit OverflowError
        idx0 = model.index(0, 0)
        self.assertTrue(model.setData(idx0, Qt.Checked, Qt.CheckStateRole))
        self.assertEqual(observed[-1], (1, 3 * 1024**3))

        # Tiered selection: >500MB should select 2 items (3GB + 800MB)
        model.select_safe_with_min_bytes(500 * 1024 * 1024)
        self.assertEqual(observed[-1][0], 2)
        self.assertEqual(observed[-1][1], 3 * 1024**3 + 800 * 1024**2)

        # Tiered selection: >2GB should select 1 item (3GB)
        model.select_safe_with_min_bytes(2 * 1024**3)
        self.assertEqual(observed[-1], (1, 3 * 1024**3))
        reader.close()

    def test_crash_guard_mtime_and_zero_registry_paths(self) -> None:
        self.assertEqual(safe_format_mtime(0), "未知")
        self.assertEqual(safe_format_mtime(-999999999999), "未知")
        self.assertEqual(safe_format_mtime(9e20), "未知")
        self.assertRegex(safe_format_mtime(1700000000), r"^\d{4}-\d{2}-\d{2}")

        d1 = os.path.join(self.tmp_root, "data_v1")
        d2 = os.path.join(self.tmp_root, "data_v2")
        os.makedirs(d1)
        with open(os.path.join(d1, "settings.json"), "w", encoding="utf-8") as f:
            f.write('{"theme":"dark"}')

        ini_fake = os.path.join(self.tmp_root, "data_path.ini")
        with patch("core.paths._local_pointer_path", return_value=ini_fake), \
             patch("core.paths._fallback_pointer_path", return_value=os.path.join(self.tmp_root, "fb.ini")):
            ok1, _ = set_data_dir(d1, migrate_existing=False)
            self.assertTrue(ok1)
            ok2, _ = set_data_dir(d2, migrate_existing=True)
            self.assertTrue(ok2)
            self.assertTrue(os.path.isfile(os.path.join(d2, "settings.json")))

    def test_win_update_and_system_slimmer_readonly(self) -> None:
        st = get_windows_update_status()
        self.assertIn("mode_summary", st)
        sys_info = get_windows_system_info()
        self.assertIn("product_name", sys_info)
        junk = scan_windows_junk()
        self.assertIsInstance(junk, list)

    def test_installer_txt_manifest_and_uninstall_residuals(self) -> None:
        import zipfile
        from installer.setup_wizard import perform_install, perform_uninstall, read_external_txt

        tpl_dir = os.path.join(self.tmp_root, "pkg")
        os.makedirs(os.path.join(tpl_dir, "安装说明"))
        os.makedirs(os.path.join(tpl_dir, "packages"))
        with open(os.path.join(tpl_dir, "安装说明", "安装声明.txt"), "w", encoding="gbk") as f:
            f.write("自定义GBK安装说明测试")

        pak_path = os.path.join(tpl_dir, "packages", "malou_app.pak")
        with zipfile.ZipFile(pak_path, "w") as zf:
            zf.writestr("马喽净盘.exe", b"MZ")
            zf.writestr("_internal/runtime.dll", b"DLL")

        loaded = read_external_txt(tpl_dir, "安装说明", "安装声明.txt")
        self.assertEqual(loaded, "自定义GBK安装说明测试")

        inst_dir = os.path.join(self.tmp_root, "installed_app")
        data_dir = os.path.join(self.tmp_root, "installed_data")
        manifest = perform_install(
            install_dir=inst_dir,
            data_dir=data_dir,
            create_desktop_lnk=False,
            create_startmenu_lnk=False,
            package_archive_path=pak_path,
            register_system_uninstall=False,
        )
        self.assertTrue(os.path.isfile(os.path.join(inst_dir, "马喽净盘.exe")))
        self.assertTrue(os.path.isfile(os.path.join(inst_dir, "_internal", "runtime.dll")))
        self.assertTrue(os.path.isfile(os.path.join(inst_dir, "data_path.ini")))
        self.assertTrue(os.path.isfile(os.path.join(inst_dir, "install_manifest.json")))

        # Create a residual file manually to verify residual detection reports it
        leftover_fp = os.path.join(inst_dir, "manual_leftover.txt")
        with open(leftover_fp, "w", encoding="utf-8") as f:
            f.write("residual")

        un_res = perform_uninstall(
            inst_dir,
            remove_data_dir=True,
            unregister_system_uninstall=False,
        )
        self.assertEqual(un_res["residuals"], [leftover_fp])


if __name__ == "__main__":
    unittest.main(verbosity=2)
