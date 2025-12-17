"""
Log viewer widget for Cage - Modern Design
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTextEdit, 
    QPushButton, QLabel, QComboBox, QFrame
)
from PyQt6.QtCore import pyqtSignal, Qt
from PyQt6.QtGui import QFont
from datetime import datetime


class LogViewer(QWidget):
    """Widget for viewing collected logs with modern design."""
    
    pause_toggled = pyqtSignal(bool)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._is_paused = False
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)
        
        # Toolbar
        toolbar = QFrame()
        toolbar.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #16213e, stop:1 #0f3460);
                border-radius: 10px;
                padding: 4px;
            }
        """)
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(16, 8, 16, 8)
        
        # Status indicator
        self.status_icon = QLabel("●")
        self.status_icon.setStyleSheet("color: #00d26a; font-size: 16px;")
        toolbar_layout.addWidget(self.status_icon)
        
        self.status_label = QLabel("Collecting logs")
        self.status_label.setStyleSheet("color: #00d26a; font-weight: 600;")
        toolbar_layout.addWidget(self.status_label)
        
        toolbar_layout.addStretch()
        
        # Filter combo
        filter_label = QLabel("Filter:")
        filter_label.setStyleSheet("color: #8892b0;")
        toolbar_layout.addWidget(filter_label)
        
        self.filter_combo = QComboBox()
        self.filter_combo.addItems(["All", "INFO", "WARNING", "ERROR"])
        self.filter_combo.setMinimumWidth(100)
        self.filter_combo.setCursor(Qt.CursorShape.PointingHandCursor)
        toolbar_layout.addWidget(self.filter_combo)
        
        toolbar_layout.addSpacing(16)
        
        # Pause button
        self.pause_btn = QPushButton("⏸  Pause")
        self.pause_btn.setCheckable(True)
        self.pause_btn.clicked.connect(self._toggle_pause)
        self.pause_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.pause_btn.setStyleSheet("""
            QPushButton {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ffa726, stop:1 #fb8c00);
                border: none;
                border-radius: 8px;
                color: white;
                font-weight: 600;
                padding: 8px 16px;
            }
            QPushButton:hover {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ffb74d, stop:1 #ffa726);
            }
            QPushButton:checked {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #00d26a, stop:1 #00b34a);
            }
        """)
        toolbar_layout.addWidget(self.pause_btn)
        
        # Clear button
        self.clear_btn = QPushButton("🗑  Clear")
        self.clear_btn.clicked.connect(self._clear_logs)
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.setStyleSheet("""
            QPushButton {
                background: transparent;
                border: 1px solid #3a3a5a;
                border-radius: 8px;
                color: #8892b0;
                padding: 8px 16px;
            }
            QPushButton:hover {
                background: #1a1a2e;
                border-color: #e94560;
                color: #e94560;
            }
        """)
        toolbar_layout.addWidget(self.clear_btn)
        
        layout.addWidget(toolbar)
        
        # Log display area
        self.text_display = QTextEdit()
        self.text_display.setReadOnly(True)
        self.text_display.setStyleSheet("""
            QTextEdit {
                background-color: #0d0d12;
                border: 1px solid #2d2d3a;
                border-radius: 4px;
                color: #d4d4d4;
                font-family: 'Consolas', 'Cascadia Code', 'Menlo', monospace;
                font-size: 11px;
                line-height: 1.4;
            }
            QTextEdit:focus {
                border-color: #00ff88;
            }
        """)
        self.text_display.setPlaceholderText("Logs will appear here when the process starts...")
        layout.addWidget(self.text_display)
    
    def _toggle_pause(self, checked: bool):
        """Toggle log collection pause state."""
        self._is_paused = checked
        if checked:
            self.pause_btn.setText("▶  Resume")
            self.status_icon.setStyleSheet("color: #8892b0; font-size: 16px;")
            self.status_label.setText("Paused")
            self.status_label.setStyleSheet("color: #8892b0; font-weight: 600;")
        else:
            self.pause_btn.setText("⏸  Pause")
            self.status_icon.setStyleSheet("color: #00d26a; font-size: 16px;")
            self.status_label.setText("Collecting logs")
            self.status_label.setStyleSheet("color: #00d26a; font-weight: 600;")
        
        self.pause_toggled.emit(checked)
    
    def _clear_logs(self):
        """Clear all logs."""
        self.text_display.clear()
    
    def append_log(self, message: str, level: str = "INFO"):
        """Append a log message with timestamp."""
        if self._is_paused:
            return
        
        timestamp = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        
        # Get color based on level
        colors = {
            "INFO": "#00ff88",
            "WARNING": "#ffa726",
            "ERROR": "#ef5350",
            "DEBUG": "#8892b0"
        }
        color = colors.get(level.upper(), "#00ff88")
        
        # Format message with styled HTML
        formatted = f'''
            <span style="color: #4a5568;">[{timestamp}]</span>
            <span style="color: {color}; font-weight: bold;">[{level}]</span>
            <span style="color: #ccd6f6;">{message}</span>
        '''
        
        self.text_display.append(formatted)
        
        # Auto-scroll to bottom
        scrollbar = self.text_display.verticalScrollBar()
        scrollbar.setValue(scrollbar.maximum())
    
    def is_paused(self) -> bool:
        """Return whether log collection is paused."""
        return self._is_paused


