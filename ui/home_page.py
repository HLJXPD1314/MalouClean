"""Minimalist monochrome Home Page with disk overview and 2 main entry cards."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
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
from ui.animations import animate_click_feedback


class EntryCard(QFrame):
    """Clickable minimalist card for primary navigation."""

    clicked = Signal()

    def __init__(
        self,
        badge: str,
        title: str,
        subtitle: str,
        bullets: list[str],
        cta: str,
        anim_enabled_fn=None,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self._anim_enabled_fn = anim_enabled_fn or (lambda: False)
        self.setObjectName("EntryCard")
        self.setCursor(Qt.PointingHandCursor)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(24, 22, 24, 22)
        lay.setSpacing(10)

        top_row = QHBoxLayout()
        badge_lbl = QLabel(badge)
        badge_lbl.setObjectName("MonoBadge")
        top_row.addWidget(badge_lbl)
        top_row.addStretch()
        lay.addLayout(top_row)

        t_lbl = QLabel(title)
        t_lbl.setStyleSheet("font-size: 20px; font-weight: 700;")
        lay.addWidget(t_lbl)

        s_lbl = QLabel(subtitle)
        s_lbl.setObjectName("MutedText")
        s_lbl.setWordWrap(True)
        lay.addWidget(s_lbl)

        lay.addSpacing(4)
        for b in bullets:
            bl = QLabel(f"· {b}")
            bl.setObjectName("MutedText")
            bl.setWordWrap(True)
            lay.addWidget(bl)

        lay.addStretch()

        btn_row = QHBoxLayout()
        btn_row.addStretch()
        btn = QPushButton(cta)
        btn.setObjectName("PrimaryBtn")
        btn.clicked.connect(self._trigger_click)
        btn_row.addWidget(btn)
        lay.addLayout(btn_row)

    def _trigger_click(self) -> None:
        animate_click_feedback(self, bool(self._anim_enabled_fn()))
        self.clicked.emit()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.LeftButton:
            self._trigger_click()
        super().mousePressEvent(event)


class HomePage(QWidget):
    open_c_hub = Signal()
    open_other_drives = Signal()
    open_toolkit = Signal()

    def __init__(self, settings: dict | None = None, parent=None) -> None:
        super().__init__(parent)
        self.settings = settings or {}
        self._drive_strip_layout: QHBoxLayout | None = None
        self._build_ui()
        self.refresh_drives()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(32, 24, 32, 28)
        root.setSpacing(20)

        # Hero header
        hero = QVBoxLayout()
        hero.setSpacing(4)
        title = QLabel("安全清理与磁盘空间分析")
        title.setObjectName("PageTitle")
        sub = QLabel("先看清用途，再勾选清理 · 所有系统核心、运行中程序与个人目录均受强保护")
        sub.setObjectName("MutedText")
        hero.addWidget(title)
        hero.addWidget(sub)
        root.addLayout(hero)

        # Disk overview strip
        strip_header = QHBoxLayout()
        lbl = QLabel("本地磁盘概览")
        lbl.setObjectName("SectionTitle")
        strip_header.addWidget(lbl)
        strip_header.addStretch()
        refresh_btn = QPushButton("刷新磁盘状态")
        refresh_btn.clicked.connect(self.refresh_drives)
        strip_header.addWidget(refresh_btn)
        root.addLayout(strip_header)

        self._drive_strip = QWidget()
        self._drive_strip_layout = QHBoxLayout(self._drive_strip)
        self._drive_strip_layout.setContentsMargins(0, 0, 0, 0)
        self._drive_strip_layout.setSpacing(12)
        root.addWidget(self._drive_strip)

        # Three main entry cards
        cards_row = QHBoxLayout()
        cards_row.setSpacing(16)

        anim_fn = lambda: bool(self.settings.get("anim_button_feedback", True))

        c_card = EntryCard(
            badge="选项一 · 系统盘",
            title="清理 C 盘",
            subtitle="进入后提供「深度清理」与「轻度清理」两种模式，精准缓解 C 盘爆满。",
            bullets=[
                "深度清理：并发全盘扫描 C 盘并自动保存记录，支持按 >500MB/>1G/>2G 分档勾选",
                "轻度清理：快速清理无害软件缓存与临时垃圾，清与不清均零影响",
            ],
            cta="进入 C 盘清理 →",
            anim_enabled_fn=anim_fn,
        )
        c_card.clicked.connect(self.open_c_hub.emit)

        other_card = EntryCard(
            badge="选项二 · 非系统盘",
            title="清理其他硬盘",
            subtitle="针对 D / E / F 盘及任意目录进行全层级分析，支持记录保存与秒开查阅。",
            bullets=[
                "高速懒加载完整目录树，勾选与展开零卡顿",
                "自动比对系统已安装列表，标出已卸载软件残留与「疑似用途」分析",
            ],
            cta="进入其他硬盘分析 →",
            anim_enabled_fn=anim_fn,
        )
        other_card.clicked.connect(self.open_other_drives.emit)

        toolkit_card = EntryCard(
            badge="选项三 · 拓展功能",
            title="更多工具",
            subtitle="系统瘦身、屏蔽 Windows 更新与多项实用专项清理工具。",
            bullets=[
                "系统瘦身：分析系统版本，手动精简系统功能、预装软件及更新杂物",
                "屏蔽 Windows 更新、超大文件专清、重复文件去重、空目录清理与记录管理",
            ],
            cta="进入更多工具 →",
            anim_enabled_fn=anim_fn,
        )
        toolkit_card.clicked.connect(self.open_toolkit.emit)

        cards_row.addWidget(c_card, 1)
        cards_row.addWidget(other_card, 1)
        cards_row.addWidget(toolkit_card, 1)
        root.addLayout(cards_row, 1)

    def refresh_drives(self) -> None:
        if self._drive_strip_layout is None:
            return
        while self._drive_strip_layout.count():
            item = self._drive_strip_layout.takeAt(0)
            if item.widget():
                item.widget().deleteLater()

        drives = get_drives()
        for d in drives:
            card = QFrame()
            card.setObjectName("Card")
            cl = QVBoxLayout(card)
            cl.setContentsMargins(16, 12, 16, 12)
            cl.setSpacing(6)

            top = QHBoxLayout()
            name_lbl = QLabel(f"{d['letter']}  {'系统盘' if d['is_system'] else '数据盘'}")
            name_lbl.setStyleSheet("font-weight: 700; font-size: 13px;")
            pct_lbl = QLabel(f"{d['percent']:.0f}%")
            pct_lbl.setObjectName("MonoBadge")
            top.addWidget(name_lbl)
            top.addStretch()
            top.addWidget(pct_lbl)
            cl.addLayout(top)

            bar = QProgressBar()
            bar.setRange(0, 100)
            bar.setValue(int(d["percent"]))
            bar.setTextVisible(False)
            cl.addWidget(bar)

            info = QLabel(f"可用 {format_size(d['free'])} / 共 {format_size(d['total'])}")
            info.setObjectName("SmallMuted")
            cl.addWidget(info)

            self._drive_strip_layout.addWidget(card, 1)
