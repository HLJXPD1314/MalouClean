"""Apple-inspired monochrome (黑白灰极简风) QSS themes, Fusion palette, and color scheme lock."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QPalette
from PySide6.QtWidgets import QApplication

LIGHT_PALETTE = {
    "bg_app": "#F5F5F7",
    "bg_surface": "#FFFFFF",
    "bg_subtle": "#EFEFF2",
    "bg_hover": "#EAEAEF",
    "bg_selected": "#E2E2E7",
    "text_primary": "#1D1D1F",
    "text_secondary": "#515154",
    "text_muted": "#86868B",
    "border": "#E5E5EA",
    "border_strong": "#C7C7CC",
    "accent": "#1D1D1F",
    "accent_text": "#FFFFFF",
    "accent_hover": "#3A3A3C",
    "bar_track": "#E5E5EA",
    "bar_fill": "#1D1D1F",
}

DARK_PALETTE = {
    "bg_app": "#0D0D0F",
    "bg_surface": "#1C1C1E",
    "bg_subtle": "#262629",
    "bg_hover": "#2C2C30",
    "bg_selected": "#36363B",
    "text_primary": "#F5F5F7",
    "text_secondary": "#AEAEB2",
    "text_muted": "#7C7C80",
    "border": "#2C2C2E",
    "border_strong": "#48484A",
    "accent": "#F5F5F7",
    "accent_text": "#0D0D0F",
    "accent_hover": "#D1D1D6",
    "bar_track": "#2C2C2E",
    "bar_fill": "#F5F5F7",
}


def get_palette(theme_name: str = "light") -> dict[str, str]:
    return DARK_PALETTE if theme_name == "dark" else LIGHT_PALETTE


def build_qpalette(theme_name: str = "light") -> QPalette:
    """Build explicit QPalette so Windows 11 OS Dark Mode never bleeds into Qt controls."""
    p = get_palette(theme_name)
    pal = QPalette()
    bg_app = QColor(p["bg_app"])
    bg_surface = QColor(p["bg_surface"])
    bg_subtle = QColor(p["bg_subtle"])
    bg_selected = QColor(p["bg_selected"])
    fg_primary = QColor(p["text_primary"])
    fg_muted = QColor(p["text_muted"])
    accent = QColor(p["accent"])
    accent_text = QColor(p["accent_text"])

    for grp in (QPalette.Active, QPalette.Inactive):
        pal.setColor(grp, QPalette.Window, bg_app)
        pal.setColor(grp, QPalette.WindowText, fg_primary)
        pal.setColor(grp, QPalette.Base, bg_surface)
        pal.setColor(grp, QPalette.AlternateBase, bg_app)
        pal.setColor(grp, QPalette.ToolTipBase, bg_surface)
        pal.setColor(grp, QPalette.ToolTipText, fg_primary)
        pal.setColor(grp, QPalette.Text, fg_primary)
        pal.setColor(grp, QPalette.Button, bg_subtle)
        pal.setColor(grp, QPalette.ButtonText, fg_primary)
        pal.setColor(grp, QPalette.BrightText, accent_text)
        pal.setColor(grp, QPalette.Highlight, bg_selected)
        pal.setColor(grp, QPalette.HighlightedText, fg_primary)
        pal.setColor(grp, QPalette.PlaceholderText, fg_muted)
        pal.setColor(grp, QPalette.Link, accent)

    pal.setColor(QPalette.Disabled, QPalette.Window, bg_app)
    pal.setColor(QPalette.Disabled, QPalette.WindowText, fg_muted)
    pal.setColor(QPalette.Disabled, QPalette.Base, bg_subtle)
    pal.setColor(QPalette.Disabled, QPalette.Text, fg_muted)
    pal.setColor(QPalette.Disabled, QPalette.Button, bg_subtle)
    pal.setColor(QPalette.Disabled, QPalette.ButtonText, fg_muted)
    return pal


def apply_app_theme(app: QApplication | None, theme_name: str = "light") -> None:
    """Force Fusion style, color scheme, full QPalette, and monochrome QSS."""
    if app is None:
        return
    app.setStyle("Fusion")
    try:
        hints = app.styleHints()
        if hasattr(hints, "setColorScheme") and hasattr(Qt, "ColorScheme"):
            hints.setColorScheme(
                Qt.ColorScheme.Dark if theme_name == "dark" else Qt.ColorScheme.Light
            )
    except Exception:
        pass
    app.setPalette(build_qpalette(theme_name))
    app.setStyleSheet(build_stylesheet(theme_name))


def build_stylesheet(theme_name: str = "light") -> str:
    p = get_palette(theme_name)
    return f"""
    * {{
        font-family: "Microsoft YaHei UI", "Segoe UI", sans-serif;
        color: {p['text_primary']};
    }}
    QMainWindow, QDialog, QMessageBox, QStackedWidget {{
        background-color: {p['bg_app']};
    }}
    QWidget#RootCanvas {{
        background-color: {p['bg_app']};
    }}
    QLabel, QCheckBox, QRadioButton {{
        background: transparent;
    }}
    QFrame#HeaderBar {{
        background-color: {p['bg_surface']};
        border-bottom: 1px solid {p['border']};
    }}
    QFrame#Card, QFrame#SurfacePanel, QFrame#InspectorPanel {{
        background-color: {p['bg_surface']};
        border: 1px solid {p['border']};
        border-radius: 12px;
    }}
    QFrame#EntryCard {{
        background-color: {p['bg_surface']};
        border: 1px solid {p['border']};
        border-radius: 14px;
    }}
    QFrame#EntryCard:hover {{
        border: 1px solid {p['accent']};
        background-color: {p['bg_hover']};
    }}
    QFrame#ActionBar {{
        background-color: {p['bg_surface']};
        border-top: 1px solid {p['border']};
    }}
    QFrame#NoticeBanner {{
        background-color: {p['bg_subtle']};
        border: 1px solid {p['border']};
        border-radius: 10px;
    }}
    QLabel#PageTitle {{
        font-size: 20px;
        font-weight: 700;
        color: {p['text_primary']};
    }}
    QLabel#SectionTitle {{
        font-size: 14px;
        font-weight: 700;
        color: {p['text_primary']};
    }}
    QLabel#MutedText {{
        font-size: 12px;
        color: {p['text_secondary']};
    }}
    QLabel#SmallMuted {{
        font-size: 11px;
        color: {p['text_muted']};
    }}
    QLabel#MonoBadge {{
        background-color: {p['bg_subtle']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        border-radius: 11px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QLabel#AdminBadge {{
        background-color: {p['accent']};
        color: {p['accent_text']};
        border-radius: 11px;
        padding: 3px 10px;
        font-size: 11px;
        font-weight: 600;
    }}
    QPushButton {{
        background-color: {p['bg_surface']};
        color: {p['text_primary']};
        border: 1px solid {p['border_strong']};
        border-radius: 8px;
        padding: 6px 14px;
        font-size: 12px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background-color: {p['bg_hover']};
        border-color: {p['accent']};
    }}
    QPushButton:pressed {{
        background-color: {p['bg_selected']};
    }}
    QPushButton:disabled {{
        color: {p['text_muted']};
        border-color: {p['border']};
        background-color: {p['bg_subtle']};
    }}
    QPushButton::menu-indicator {{
        subcontrol-origin: padding;
        subcontrol-position: right center;
        right: 6px;
    }}
    QPushButton#PrimaryBtn {{
        background-color: {p['accent']};
        color: {p['accent_text']};
        border: 1px solid {p['accent']};
    }}
    QPushButton#PrimaryBtn:hover {{
        background-color: {p['accent_hover']};
        border-color: {p['accent_hover']};
    }}
    QPushButton#PrimaryBtn:disabled {{
        background-color: {p['border_strong']};
        color: {p['bg_surface']};
        border-color: {p['border_strong']};
    }}
    QPushButton#PillBtn {{
        background-color: {p['bg_subtle']};
        color: {p['text_secondary']};
        border: 1px solid {p['border']};
        border-radius: 14px;
        padding: 4px 12px;
        font-size: 12px;
        font-weight: 500;
    }}
    QPushButton#PillBtn:checked {{
        background-color: {p['accent']};
        color: {p['accent_text']};
        border-color: {p['accent']};
        font-weight: 600;
    }}
    QPushButton#LinkBtn {{
        background: transparent;
        border: none;
        color: {p['text_secondary']};
        padding: 4px 8px;
        font-weight: 600;
    }}
    QPushButton#LinkBtn:hover {{
        color: {p['text_primary']};
        background-color: {p['bg_subtle']};
        border-radius: 6px;
    }}
    QMenu {{
        background-color: {p['bg_surface']};
        color: {p['text_primary']};
        border: 1px solid {p['border_strong']};
        border-radius: 10px;
        padding: 4px;
    }}
    QMenu::item {{
        padding: 6px 14px;
        border-radius: 6px;
    }}
    QMenu::item:selected {{
        background-color: {p['bg_selected']};
    }}
    QLineEdit, QComboBox, QTextEdit {{
        background-color: {p['bg_surface']};
        color: {p['text_primary']};
        border: 1px solid {p['border_strong']};
        border-radius: 8px;
        padding: 6px 10px;
        font-size: 12px;
        selection-background-color: {p['accent']};
        selection-color: {p['accent_text']};
    }}
    QLineEdit:focus, QComboBox:focus, QTextEdit:focus {{
        border: 1px solid {p['accent']};
    }}
    QComboBox::drop-down {{
        border: none;
        width: 24px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['bg_surface']};
        color: {p['text_primary']};
        border: 1px solid {p['border_strong']};
        selection-background-color: {p['bg_selected']};
        selection-color: {p['text_primary']};
    }}
    QProgressBar {{
        background-color: {p['bar_track']};
        border: none;
        border-radius: 3px;
        height: 6px;
        text-align: center;
    }}
    QProgressBar::chunk {{
        background-color: {p['bar_fill']};
        border-radius: 3px;
    }}
    QTreeView, QTreeWidget, QTableWidget {{
        background-color: {p['bg_surface']};
        color: {p['text_primary']};
        border: 1px solid {p['border']};
        border-radius: 10px;
        alternate-background-color: {p['bg_app']};
        outline: none;
        font-size: 12px;
    }}
    QTreeView::item, QTreeWidget::item {{
        height: 30px;
        padding: 2px 4px;
        border-bottom: 1px solid {p['bg_subtle']};
    }}
    QTreeView::item:hover, QTreeWidget::item:hover {{
        background-color: {p['bg_hover']};
    }}
    QTreeView::item:selected, QTreeWidget::item:selected {{
        background-color: {p['bg_selected']};
        color: {p['text_primary']};
    }}
    QHeaderView::section {{
        background-color: {p['bg_subtle']};
        color: {p['text_secondary']};
        border: none;
        border-bottom: 1px solid {p['border']};
        padding: 6px 10px;
        font-size: 11px;
        font-weight: 700;
    }}
    QSplitter::handle {{
        background-color: {p['border']};
        width: 1px;
        margin: 4px 2px;
    }}
    QScrollArea {{
        border: 1px solid {p['border']};
        border-radius: 10px;
        background-color: {p['bg_surface']};
    }}
    QScrollArea > QWidget > QWidget {{
        background-color: {p['bg_surface']};
    }}
    QScrollBar:vertical {{
        background: transparent;
        width: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:vertical {{
        background: {p['border_strong']};
        border-radius: 4px;
        min-height: 28px;
    }}
    QScrollBar::handle:vertical:hover {{
        background: {p['text_muted']};
    }}
    QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
        height: 0px;
    }}
    QScrollBar:horizontal {{
        background: transparent;
        height: 8px;
        margin: 2px;
    }}
    QScrollBar::handle:horizontal {{
        background: {p['border_strong']};
        border-radius: 4px;
        min-width: 28px;
    }}
    QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {{
        width: 0px;
    }}
    QCheckBox {{
        spacing: 6px;
        font-size: 12px;
    }}
    QCheckBox::indicator {{
        width: 15px;
        height: 15px;
        border-radius: 4px;
        border: 1px solid {p['border_strong']};
        background-color: {p['bg_surface']};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p['accent']};
        border-color: {p['accent']};
    }}
    QTabWidget::pane {{
        border: 1px solid {p['border']};
        background-color: {p['bg_surface']};
        border-radius: 10px;
        top: -1px;
    }}
    QTabBar::tab {{
        background-color: {p['bg_subtle']};
        color: {p['text_secondary']};
        border: 1px solid {p['border']};
        padding: 8px 16px;
        margin-right: 4px;
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        font-size: 12px;
        font-weight: 600;
    }}
    QTabBar::tab:selected {{
        background-color: {p['accent']};
        color: {p['accent_text']};
        border-color: {p['accent']};
    }}
    QTabBar::tab:hover:!selected {{
        background-color: {p['bg_hover']};
    }}
    """
