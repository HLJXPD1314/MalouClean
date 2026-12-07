"""C: Drive Cleanup Hub presenting Deep Clean and Light Clean options."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.models import format_size
from core.scanner import get_drives
from ui.home_page import EntryCard


class CHubPage(QWidget):
    back_home = Signal()
    open_deep_c = Signal()
    open_light_c = Signal()

    def __init__(self, settings: dict | None = None, parent=None) -> None:
        super().__init__(parent)
        self.settings = settings or {}
        self._c_info_lbl: QLabel | None = None
        self._c_bar: QProgressBar | None = None
        self._build_ui()
        self.refresh_c_status()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 24, 32, 28)
        root.setSpacing(18)

        nav = QHBoxLayout()
        back_btn = QPushButton("← 返回首页")
        back_btn.clicked.connect(self.back_home.emit)
        nav.addWidget(back_btn)
        nav.addStretch()
        root.addLayout(nav)

        title = QLabel("清理 C 盘 · 选择清理模式")
        title.setObjectName("PageTitle")
        sub = QLabel("可根据需要选择「深度全盘分析清理」或「零风险轻度缓存清理」")
        sub.setObjectName("MutedText")
        root.addWidget(title)
        root.addWidget(sub)

        # C: drive status strip
        status_card = QFrame()
        status_card.setObjectName("Card")
        sl = QVBoxLayout(status_card)
        sl.setContentsMargins(18, 14, 18, 14)
        sl.setSpacing(8)
        top_r = QHBoxLayout()
        c_title = QLabel("C: 系统盘实时空间")
        c_title.setObjectName("SectionTitle")
        self._c_info_lbl = QLabel("读取中...")
        self._c_info_lbl.setObjectName("MutedText")
        top_r.addWidget(c_title)
        top_r.addStretch()
        top_r.addWidget(self._c_info_lbl)
        sl.addLayout(top_r)

        self._c_bar = QProgressBar()
        self._c_bar.setRange(0, 100)
        self._c_bar.setTextVisible(False)
        sl.addWidget(self._c_bar)
        root.addWidget(status_card)

        # Two sub-options
        row = QHBoxLayout()
        row.setSpacing(18)

        anim_fn = lambda: bool(self.settings.get("anim_button_feedback", True))

        deep_card = EntryCard(
            badge="子选项 1 · 全面精准",
            title="深度清理",
            subtitle="调用最高权限扫描整个 C 盘的所有文件夹与文件，一个不剩。",
            bullets=[
                "自动安全分级：安全可清 / 谨慎确认 / 系统不可清理",
                "支持按 >100MB / >500MB / >1GB / >2GB 精准勾选安全项",
                "内置用途库 + 一键联网搜索标注未知文件夹到底是干嘛的",
            ],
            cta="进入深度清理 →",
            anim_enabled_fn=anim_fn,
        )
        deep_card.clicked.connect(self.open_deep_c.emit)

        light_card = EntryCard(
            badge="子选项 2 · 快速无感",
            title="轻度清理",
            subtitle="简单清理 C 盘常见软件缓存与系统临时垃圾，秒级完成。",
            bullets=[
                "涵盖系统临时目录、浏览器缓存、更新缓存、显卡着色器与开发缓存",
                "绝不触碰聊天记录、密码、书签及个人文档",
                "清与不清均完全不影响任何软件的正常运行",
            ],
            cta="进入轻度清理 →",
            anim_enabled_fn=anim_fn,
        )
        light_card.clicked.connect(self.open_light_c.emit)

        row.addWidget(deep_card, 1)
        row.addWidget(light_card, 1)
        root.addLayout(row, 1)

    def refresh_c_status(self) -> None:
        drives = get_drives()
        c_drive = next((d for d in drives if d["is_system"]), None)
        if c_drive and self._c_info_lbl and self._c_bar:
            self._c_bar.setValue(int(c_drive["percent"]))
            self._c_info_lbl.setText(
                f"已用 {format_size(c_drive['used'])} / 共 {format_size(c_drive['total'])} · 剩余可用 {format_size(c_drive['free'])}"
            )
