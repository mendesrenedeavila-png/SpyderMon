"""
Control panel widget for Cage - Modern Design (Compact)
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QPushButton, QLabel, QFrame
)
from PyQt6.QtCore import pyqtSignal, Qt


class ControlPanel(QWidget):
    """Widget for process control buttons with modern compact design."""
    
    start_clicked = pyqtSignal()
    pause_clicked = pyqtSignal()
    stop_clicked = pyqtSignal()
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        # Main layout - horizontal
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # Start button
        self.start_btn = self._create_btn("▶ Start", "#2e7d32", "startButton")
        self.start_btn.clicked.connect(self.start_clicked.emit)
        self.start_btn.setToolTip("Start the application")
        layout.addWidget(self.start_btn)
        
        # Pause button
        self.pause_btn = self._create_btn("⏸ Pause", "#f57c00", "pauseButton")
        self.pause_btn.clicked.connect(self.pause_clicked.emit)
        self.pause_btn.setEnabled(False)
        self.pause_btn.setToolTip("Pause/Resume execution")
        layout.addWidget(self.pause_btn)
        
        # Stop button
        self.stop_btn = self._create_btn("⏹ Stop", "#c62828", "stopButton")
        self.stop_btn.clicked.connect(self.stop_clicked.emit)
        self.stop_btn.setEnabled(False)
        self.stop_btn.setToolTip("Stop the application")
        layout.addWidget(self.stop_btn)
    
    def _create_btn(self, text: str, color: str, obj_name: str) -> QPushButton:
        """Create a styled button."""
        btn = QPushButton(text)
        btn.setObjectName(obj_name)
        btn.setCursor(Qt.CursorShape.PointingHandCursor)
        btn.setFixedHeight(36)
        btn.setStyleSheet(f"""
            QPushButton {{
                background-color: {color};
                color: white;
                border: none;
                border-radius: 4px;
                font-weight: 600;
                padding: 0 16px;
                min-width: 80px;
            }}
            QPushButton:hover {{
                background-color: {color}dd;
            }}
            QPushButton:pressed {{
                background-color: {color}aa;
            }}
            QPushButton:disabled {{
                background-color: #3e3e42;
                color: #808080;
            }}
        """)
        return btn
    
    def set_start_enabled(self, enabled: bool):
        """Enable/disable start button."""
        self.start_btn.setEnabled(enabled)
    
    def set_running_state(self, running: bool):
        """Update button states based on running state."""
        self.start_btn.setEnabled(not running)
        self.pause_btn.setEnabled(running)
        self.stop_btn.setEnabled(running)
    
    def set_pause_text(self, text: str):
        """Update pause button text."""
        self.pause_btn.setText(text)


