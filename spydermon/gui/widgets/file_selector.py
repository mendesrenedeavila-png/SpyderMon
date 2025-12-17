"""
File selector widget for Cage - Modern Design (Clean)
"""

from PyQt6.QtWidgets import (
    QWidget, QHBoxLayout, QLineEdit, QPushButton, QFileDialog, QLabel
)
from PyQt6.QtCore import pyqtSignal, Qt


class FileSelector(QWidget):
    """Widget for selecting an executable file - clean compact version."""
    
    file_selected = pyqtSignal(str)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # File path input with improved styling
        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Select an executable to analyze...")
        self.path_input.setReadOnly(True)
        self.path_input.setFixedHeight(36)
        self.path_input.setCursor(Qt.CursorShape.PointingHandCursor)
        self.path_input.mousePressEvent = lambda e: self.browse()
        self.path_input.setStyleSheet("""
            QLineEdit {
                background-color: #1a1a2e;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                padding-left: 10px;
                color: #d4d4d4;
                font-size: 13px;
            }
            QLineEdit:hover {
                border-color: #569cd6;
            }
        """)
        layout.addWidget(self.path_input, 1)
        
        # Browse button
        self.browse_btn = QPushButton("📁 Browse")
        self.browse_btn.setFixedHeight(36)
        self.browse_btn.setMinimumWidth(100)
        self.browse_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.browse_btn.clicked.connect(self.browse)
        self.browse_btn.setStyleSheet("""
            QPushButton {
                background-color: #264f78;
                border: none;
                border-radius: 4px;
                color: white;
                font-weight: 500;
                padding: 0 16px;
            }
            QPushButton:hover {
                background-color: #2d5a88;
            }
            QPushButton:pressed {
                background-color: #1e3f68;
            }
        """)
        layout.addWidget(self.browse_btn)
    
    def browse(self):
        """Open file dialog to select executable."""
        file_path, _ = QFileDialog.getOpenFileName(
            self,
            "Select Executable",
            "",
            "Executables (*.exe);;All files (*.*)"
        )
        
        if file_path:
            self.path_input.setText(file_path)
            self.file_selected.emit(file_path)
    
    def get_file_path(self) -> str:
        """Return the selected file path."""
        return self.path_input.text()
    
    def set_file_path(self, path: str):
        """Set the file path."""
        self.path_input.setText(path)
        self.file_selected.emit(path)


