"""Apple-inspired subtle, DWM-safe animations for MalouClean (no black-buffer QGraphicsOpacityEffect)."""

from __future__ import annotations

from PySide6.QtCore import QEasingCurve, QPropertyAnimation, QTimer
from PySide6.QtWidgets import QWidget


def animate_window_fade_in(window: QWidget, enabled: bool = True, duration: int = 220) -> None:
    """Smoothly fade in a top-level window on open without a 0.0 black flash."""
    if not enabled:
        window.setWindowOpacity(1.0)
        return
    window.setWindowOpacity(0.05)
    anim = QPropertyAnimation(window, b"windowOpacity", window)
    anim.setDuration(duration)
    anim.setStartValue(0.05)
    anim.setEndValue(1.0)
    anim.setEasingCurve(QEasingCurve.OutCubic)
    window._fade_in_anim = anim
    anim.start(QPropertyAnimation.DeleteWhenStopped)


def animate_window_fade_out(
    window: QWidget,
    enabled: bool,
    on_finished,
    duration: int = 170,
) -> None:
    """Smoothly fade out a window before closing."""
    if not enabled:
        on_finished()
        return
    anim = QPropertyAnimation(window, b"windowOpacity", window)
    anim.setDuration(duration)
    anim.setStartValue(window.windowOpacity())
    anim.setEndValue(0.05)
    anim.setEasingCurve(QEasingCurve.OutCubic)
    anim.finished.connect(on_finished)
    window._fade_out_anim = anim
    anim.start(QPropertyAnimation.DeleteWhenStopped)


def animate_widget_fade_in(widget: QWidget, enabled: bool = True, duration: int = 160) -> None:
    """Ensure clean transition without QGraphicsOpacityEffect DWM black-surface artifacts."""
    widget.setGraphicsEffect(None)
    if not enabled:
        return
    # Subtle geometry settle on child layout without offscreen pixel buffer
    orig_margins = widget.contentsMargins()
    widget.setContentsMargins(
        orig_margins.left(),
        orig_margins.top() + 4,
        orig_margins.right(),
        max(0, orig_margins.bottom() - 4),
    )
    QTimer.singleShot(
        max(40, duration // 2),
        lambda: widget.setContentsMargins(orig_margins),
    )


def animate_click_feedback(widget: QWidget, enabled: bool = True) -> None:
    """Subtle border feedback pulse when clicking cards without offscreen black artifacts."""
    widget.setGraphicsEffect(None)
    if not enabled:
        return
    orig_style = widget.styleSheet()
    widget.setStyleSheet(orig_style + "\nQFrame#EntryCard { border: 2px solid #1D1D1F; }")
    QTimer.singleShot(130, lambda: widget.setStyleSheet(orig_style))
