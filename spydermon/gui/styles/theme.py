"""
Subtle Dark theme for Cage application
Clean, professional design with muted colors
"""

from PyQt6.QtWidgets import QApplication
from PyQt6.QtGui import QPalette, QColor


DARK_STYLE = """
/* ========================================
   CAGE - Subtle Dark Theme
   Professional & Clean Design
   ======================================== */

/* Global Settings */
* {
    font-family: "Segoe UI", "SF Pro Display", sans-serif;
    font-size: 12px;
}

QMainWindow {
    background-color: #1e1e1e;
}

QWidget {
    background-color: #1e1e1e;
    color: #d4d4d4;
}

/* ========================================
   GROUP BOXES - Card Style
   ======================================== */
QGroupBox {
    background-color: #252526;
    border: 1px solid #3c3c3c;
    border-radius: 8px;
    margin-top: 14px;
    padding: 14px;
    padding-top: 20px;
    font-weight: 600;
    font-size: 12px;
}

QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    padding: 2px 10px;
    background-color: #2d2d30;
    border-radius: 4px;
    color: #9cdcfe;
    left: 10px;
}

/* ========================================
   TAB WIDGET
   ======================================== */
QTabWidget::pane {
    background-color: #252526;
    border: 1px solid #3c3c3c;
    border-radius: 8px;
    padding: 6px;
    top: -1px;
}

QTabBar {
    background: transparent;
}

QTabBar::tab {
    background-color: #2d2d30;
    color: #808080;
    padding: 10px 20px;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    border: 1px solid #3c3c3c;
    border-bottom: none;
    font-weight: 500;
}

QTabBar::tab:selected {
    background-color: #252526;
    color: #d4d4d4;
    border-color: #3c3c3c;
    border-bottom: 2px solid #569cd6;
}

QTabBar::tab:hover:!selected {
    background-color: #333337;
    color: #d4d4d4;
}

/* ========================================
   BUTTONS - Clean & Subtle
   ======================================== */
QPushButton {
    background-color: #333337;
    border: 1px solid #3c3c3c;
    border-radius: 6px;
    padding: 8px 16px;
    color: #d4d4d4;
    font-weight: 500;
    min-height: 18px;
}

QPushButton:hover {
    background-color: #3c3c40;
    border-color: #505050;
}

QPushButton:pressed {
    background-color: #2a2a2e;
}

QPushButton:disabled {
    background-color: #2d2d30;
    color: #5a5a5a;
    border-color: #3c3c3c;
}

QPushButton:checked {
    background-color: #264f78;
    border-color: #569cd6;
    color: #ffffff;
}

/* Start Button - Subtle Green */
QPushButton#startButton {
    background-color: #2d5a3d;
    border: 1px solid #3d7a4d;
    color: #98d4a8;
    font-weight: 600;
    font-size: 13px;
    padding: 12px 24px;
    border-radius: 6px;
}

QPushButton#startButton:hover {
    background-color: #3d6a4d;
    border-color: #4d8a5d;
}

QPushButton#startButton:pressed {
    background-color: #1d4a2d;
}

QPushButton#startButton:disabled {
    background-color: #2d2d30;
    border-color: #3c3c3c;
    color: #5a5a5a;
}

/* Pause Button - Subtle Orange */
QPushButton#pauseButton {
    background-color: #5a4a2d;
    border: 1px solid #7a6a3d;
    color: #d4b878;
    font-weight: 600;
    font-size: 13px;
    padding: 12px 24px;
    border-radius: 6px;
}

QPushButton#pauseButton:hover {
    background-color: #6a5a3d;
    border-color: #8a7a4d;
}

QPushButton#pauseButton:pressed {
    background-color: #4a3a1d;
}

QPushButton#pauseButton:disabled {
    background-color: #2d2d30;
    border-color: #3c3c3c;
    color: #5a5a5a;
}

/* Stop Button - Subtle Red */
QPushButton#stopButton {
    background-color: #5a2d2d;
    border: 1px solid #7a3d3d;
    color: #d49898;
    font-weight: 600;
    font-size: 13px;
    padding: 12px 24px;
    border-radius: 6px;
}

QPushButton#stopButton:hover {
    background-color: #6a3d3d;
    border-color: #8a4d4d;
}

QPushButton#stopButton:pressed {
    background-color: #4a1d1d;
}

QPushButton#stopButton:disabled {
    background-color: #2d2d30;
    border-color: #3c3c3c;
    color: #5a5a5a;
}

/* ========================================
   LINE EDIT
   ======================================== */
QLineEdit {
    background-color: #1e1e1e;
    border: 1px solid #3c3c3c;
    border-radius: 6px;
    padding: 10px 14px;
    color: #d4d4d4;
    font-size: 12px;
    selection-background-color: #264f78;
}

QLineEdit:focus {
    border-color: #569cd6;
}

QLineEdit:disabled {
    background-color: #252526;
    color: #5a5a5a;
    border-color: #3c3c3c;
}

QLineEdit::placeholder {
    color: #6a6a6a;
}

/* ========================================
   COMBO BOX
   ======================================== */
QComboBox {
    background-color: #333337;
    border: 1px solid #3c3c3c;
    border-radius: 6px;
    padding: 6px 10px;
    color: #d4d4d4;
    min-width: 80px;
}

QComboBox:hover {
    border-color: #505050;
}

QComboBox::drop-down {
    border: none;
    width: 20px;
}

QComboBox::down-arrow {
    image: none;
    border-left: 4px solid transparent;
    border-right: 4px solid transparent;
    border-top: 5px solid #808080;
    margin-right: 6px;
}

QComboBox QAbstractItemView {
    background-color: #252526;
    border: 1px solid #3c3c3c;
    border-radius: 6px;
    selection-background-color: #264f78;
    outline: none;
}

/* ========================================
   SLIDERS - Thicker
   ======================================== */
QSlider::groove:horizontal {
    border: none;
    height: 12px;
    background-color: #3c3c3c;
    border-radius: 6px;
}

QSlider::handle:horizontal {
    background-color: #569cd6;
    border: none;
    width: 22px;
    height: 22px;
    margin: -5px 0;
    border-radius: 11px;
}

QSlider::handle:horizontal:hover {
    background-color: #6aadea;
}

QSlider::handle:horizontal:disabled {
    background-color: #4a4a4a;
}

QSlider::sub-page:horizontal {
    background-color: #569cd6;
    border-radius: 6px;
}

QSlider::sub-page:horizontal:disabled {
    background-color: #3c3c3c;
}

/* ========================================
   SPIN BOX
   ======================================== */
QSpinBox {
    background-color: #1e1e1e;
    border: 1px solid #3c3c3c;
    border-radius: 6px;
    padding: 6px 10px;
    color: #d4d4d4;
    font-size: 12px;
}

QSpinBox:focus {
    border-color: #569cd6;
}

QSpinBox::up-button, QSpinBox::down-button {
    background-color: #333337;
    border: none;
    width: 18px;
    border-radius: 3px;
    margin: 2px;
}

QSpinBox::up-button:hover, QSpinBox::down-button:hover {
    background-color: #3c3c40;
}

QSpinBox::up-arrow {
    border-left: 3px solid transparent;
    border-right: 3px solid transparent;
    border-bottom: 4px solid #808080;
}

QSpinBox::down-arrow {
    border-left: 3px solid transparent;
    border-right: 3px solid transparent;
    border-top: 4px solid #808080;
}

/* ========================================
   CHECKBOX
   ======================================== */
QCheckBox {
    spacing: 8px;
    font-size: 12px;
}

QCheckBox::indicator {
    width: 18px;
    height: 18px;
    border: 1px solid #505050;
    border-radius: 4px;
    background-color: #1e1e1e;
}

QCheckBox::indicator:checked {
    background-color: #569cd6;
    border-color: #569cd6;
}

QCheckBox::indicator:hover {
    border-color: #569cd6;
}

/* ========================================
   TEXT EDIT - Console
   ======================================== */
QTextEdit {
    background-color: #1a1a1a;
    color: #4ec9b0;
    border: 1px solid #3c3c3c;
    border-radius: 6px;
    padding: 10px;
    font-family: "Cascadia Code", "Fira Code", "Consolas", monospace;
    font-size: 11px;
    selection-background-color: #264f78;
}

QTextEdit:focus {
    border-color: #4ec9b0;
}

/* ========================================
   STATUS BAR
   ======================================== */
QStatusBar {
    background-color: #007acc;
    color: #ffffff;
    border: none;
    padding: 4px 8px;
    font-size: 11px;
}

/* ========================================
   MENU BAR
   ======================================== */
QMenuBar {
    background-color: #2d2d30;
    color: #d4d4d4;
    border-bottom: 1px solid #3c3c3c;
    padding: 2px;
}

QMenuBar::item {
    padding: 6px 12px;
    border-radius: 4px;
}

QMenuBar::item:selected {
    background-color: #3c3c40;
}

QMenu {
    background-color: #252526;
    border: 1px solid #3c3c3c;
    border-radius: 6px;
    padding: 6px;
}

QMenu::item {
    padding: 8px 20px;
    border-radius: 4px;
}

QMenu::item:selected {
    background-color: #264f78;
}

QMenu::separator {
    height: 1px;
    background-color: #3c3c3c;
    margin: 4px 8px;
}

/* ========================================
   SCROLL BARS
   ======================================== */
QScrollBar:vertical {
    background-color: #1e1e1e;
    width: 10px;
    border: none;
    border-radius: 5px;
    margin: 2px;
}

QScrollBar::handle:vertical {
    background-color: #5a5a5a;
    border-radius: 5px;
    min-height: 30px;
}

QScrollBar::handle:vertical:hover {
    background-color: #6a6a6a;
}

QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {
    background: none;
}

QScrollBar:horizontal {
    background-color: #1e1e1e;
    height: 10px;
    border: none;
    border-radius: 5px;
    margin: 2px;
}

QScrollBar::handle:horizontal {
    background-color: #5a5a5a;
    border-radius: 5px;
    min-width: 30px;
}

QScrollBar::handle:horizontal:hover {
    background-color: #6a6a6a;
}

QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal {
    width: 0px;
}

/* ========================================
   LABELS
   ======================================== */
QLabel#statusRunning {
    color: #4ec9b0;
    font-weight: 600;
    font-size: 13px;
}

QLabel#statusStopped {
    color: #808080;
    font-weight: 600;
    font-size: 13px;
}

QLabel#statusPaused {
    color: #dcdcaa;
    font-weight: 600;
    font-size: 13px;
}

QLabel#headerTitle {
    font-size: 22px;
    font-weight: 600;
    color: #569cd6;
}

QLabel#headerSubtitle {
    font-size: 11px;
    color: #808080;
}

/* ========================================
   TOOLTIPS
   ======================================== */
QToolTip {
    background-color: #252526;
    color: #d4d4d4;
    border: 1px solid #3c3c3c;
    border-radius: 4px;
    padding: 6px 10px;
    font-size: 11px;
}
"""


LIGHT_STYLE = """
/* ========================================
   CAGE - Light Theme
   Professional & Clean Design
   ======================================== */

/* Global Settings */
* {
    font-family: "Segoe UI", "SF Pro Display", sans-serif;
    font-size: 12px;
}

QMainWindow {
    background-color: #ffffff;
}

QWidget {
    background-color: #ffffff;
    color: #333333;
}

/* ========================================
   GROUP BOXES - Card Style
   ======================================== */
QGroupBox {
    background-color: #f5f5f5;
    border: 1px solid #e0e0e0;
    border-radius: 8px;
    margin-top: 14px;
    padding: 14px;
    padding-top: 20px;
    font-weight: 600;
    font-size: 12px;
}

QGroupBox::title {
    subcontrol-origin: margin;
    subcontrol-position: top left;
    padding: 2px 10px;
    background-color: #e8e8e8;
    border-radius: 4px;
    color: #0066cc;
    left: 10px;
}

/* ========================================
   TAB WIDGET
   ======================================== */
QTabWidget::pane {
    background-color: #f5f5f5;
    border: 1px solid #e0e0e0;
    border-radius: 8px;
    padding: 6px;
    top: -1px;
}

QTabBar {
    background: transparent;
}

QTabBar::tab {
    background-color: #e8e8e8;
    color: #666666;
    padding: 10px 20px;
    margin-right: 2px;
    border-top-left-radius: 6px;
    border-top-right-radius: 6px;
    border: 1px solid #e0e0e0;
    border-bottom: none;
    font-weight: 500;
}

QTabBar::tab:selected {
    background-color: #f5f5f5;
    color: #333333;
    border-color: #e0e0e0;
    border-bottom: 2px solid #0066cc;
}

QTabBar::tab:hover:!selected {
    background-color: #f0f0f0;
    color: #333333;
}

/* ========================================
   BUTTONS - Clean & Subtle
   ======================================== */
QPushButton {
    background-color: #f0f0f0;
    border: 1px solid #d0d0d0;
    border-radius: 6px;
    padding: 8px 16px;
    color: #333333;
    font-weight: 500;
    min-height: 18px;
}

QPushButton:hover {
    background-color: #e8e8e8;
    border-color: #c0c0c0;
}

QPushButton:pressed {
    background-color: #d8d8d8;
}

QPushButton:disabled {
    background-color: #f5f5f5;
    color: #aaaaaa;
    border-color: #e0e0e0;
}

QPushButton:checked {
    background-color: #0066cc;
    border-color: #0055aa;
    color: #ffffff;
}

/* Start Button - Green */
QPushButton#startButton {
    background-color: #4caf50;
    border: 1px solid #45a049;
    color: #ffffff;
    font-weight: 600;
    font-size: 13px;
    padding: 12px 24px;
    border-radius: 6px;
}

QPushButton#startButton:hover {
    background-color: #45a049;
}

/* Stop Button - Red */
QPushButton#stopButton {
    background-color: #f44336;
    border: 1px solid #e53935;
    color: #ffffff;
    font-weight: 600;
    font-size: 13px;
    padding: 12px 24px;
    border-radius: 6px;
}

QPushButton#stopButton:hover {
    background-color: #e53935;
}

/* ========================================
   LINE EDIT
   ======================================== */
QLineEdit {
    background-color: #ffffff;
    border: 1px solid #d0d0d0;
    border-radius: 6px;
    padding: 10px 14px;
    color: #333333;
    font-size: 12px;
    selection-background-color: #0066cc;
}

QLineEdit:focus {
    border-color: #0066cc;
}

/* ========================================
   TEXT EDIT - Console
   ======================================== */
QTextEdit {
    background-color: #fafafa;
    color: #333333;
    border: 1px solid #d0d0d0;
    border-radius: 6px;
    padding: 10px;
    font-family: "Cascadia Code", "Fira Code", "Consolas", monospace;
    font-size: 11px;
    selection-background-color: #0066cc;
}

/* ========================================
   STATUS BAR
   ======================================== */
QStatusBar {
    background-color: #0066cc;
    color: #ffffff;
    border: none;
    padding: 4px 8px;
    font-size: 11px;
}

/* ========================================
   MENU BAR
   ======================================== */
QMenuBar {
    background-color: #f5f5f5;
    color: #333333;
    border-bottom: 1px solid #e0e0e0;
    padding: 2px;
}

QMenuBar::item {
    padding: 6px 12px;
    border-radius: 4px;
}

QMenuBar::item:selected {
    background-color: #e0e0e0;
}

QMenu {
    background-color: #ffffff;
    border: 1px solid #e0e0e0;
    border-radius: 6px;
    padding: 6px;
}

QMenu::item {
    padding: 8px 20px;
    border-radius: 4px;
}

QMenu::item:selected {
    background-color: #0066cc;
    color: #ffffff;
}

/* ========================================
   SCROLL BARS
   ======================================== */
QScrollBar:vertical {
    background-color: #f5f5f5;
    width: 10px;
    border: none;
    border-radius: 5px;
    margin: 2px;
}

QScrollBar::handle:vertical {
    background-color: #c0c0c0;
    border-radius: 5px;
    min-height: 30px;
}

QScrollBar::handle:vertical:hover {
    background-color: #a0a0a0;
}

QScrollBar:horizontal {
    background-color: #f5f5f5;
    height: 10px;
    border: none;
    border-radius: 5px;
    margin: 2px;
}

QScrollBar::handle:horizontal {
    background-color: #c0c0c0;
    border-radius: 5px;
    min-width: 30px;
}

/* ========================================
   TOOLTIPS
   ======================================== */
QToolTip {
    background-color: #333333;
    color: #ffffff;
    border: none;
    border-radius: 4px;
    padding: 6px 10px;
    font-size: 11px;
}
"""


import os


class ThemeManager:
    """
    Theme manager with Dark/Light mode support and persistence.
    
    Usage:
        theme = ThemeManager()
        theme.apply_to(window)
        theme.toggle()  # Switch between dark/light
    """
    
    CONFIG_DIR = os.path.join(os.path.expanduser("~"), ".cage")
    CONFIG_FILE = os.path.join(CONFIG_DIR, "theme.txt")
    
    DARK = "dark"
    LIGHT = "light"
    
    def __init__(self):
        self._current_theme = self._load_preference()
        self._widgets = []
    
    def _load_preference(self) -> str:
        """Load theme preference from config file."""
        try:
            if os.path.exists(self.CONFIG_FILE):
                with open(self.CONFIG_FILE, 'r') as f:
                    theme = f.read().strip().lower()
                    if theme in (self.DARK, self.LIGHT):
                        return theme
        except:
            pass
        return self.DARK  # Default to dark
    
    def _save_preference(self):
        """Save theme preference to config file."""
        try:
            os.makedirs(self.CONFIG_DIR, exist_ok=True)
            with open(self.CONFIG_FILE, 'w') as f:
                f.write(self._current_theme)
        except:
            pass
    
    @property
    def current_theme(self) -> str:
        """Get current theme name."""
        return self._current_theme
    
    @property
    def is_dark(self) -> bool:
        """Check if current theme is dark."""
        return self._current_theme == self.DARK
    
    def get_stylesheet(self) -> str:
        """Get current theme stylesheet."""
        if self._current_theme == self.LIGHT:
            return LIGHT_STYLE
        return DARK_STYLE
    
    def apply_to(self, widget):
        """Apply current theme to a widget."""
        widget.setStyleSheet(self.get_stylesheet())
        if widget not in self._widgets:
            self._widgets.append(widget)
    
    def set_theme(self, theme: str):
        """Set theme and apply to all registered widgets."""
        if theme not in (self.DARK, self.LIGHT):
            return
        
        self._current_theme = theme
        self._save_preference()
        
        # Apply to all registered widgets
        stylesheet = self.get_stylesheet()
        for widget in self._widgets:
            try:
                widget.setStyleSheet(stylesheet)
            except:
                pass
    
    def toggle(self):
        """Toggle between dark and light themes."""
        new_theme = self.LIGHT if self._current_theme == self.DARK else self.DARK
        self.set_theme(new_theme)
        return new_theme


# Global theme manager instance
_theme_manager = None


def get_theme_manager() -> ThemeManager:
    """Get the global theme manager instance."""
    global _theme_manager
    if _theme_manager is None:
        _theme_manager = ThemeManager()
    return _theme_manager


def apply_dark_theme(widget):
    """Apply the current theme to a widget (legacy function)."""
    get_theme_manager().apply_to(widget)


