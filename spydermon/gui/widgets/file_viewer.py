"""
File access viewer widget for Cage
Shows files opened by the monitored process
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QPushButton, QLabel, QHeaderView, QFrame, QTreeWidget, QTreeWidgetItem,
    QTabWidget
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QColor
from typing import List, Dict
from collections import defaultdict
from datetime import datetime


# File category icons
CATEGORY_ICONS = {
    "document": "📄",
    "code": "💻",
    "config": "⚙️",
    "database": "🗄️",
    "image": "🖼️",
    "audio": "🎵",
    "video": "🎬",
    "archive": "📦",
    "executable": "⚡",
    "log": "📋",
    "temp": "🗑️",
    "other": "📁",
}


class FileAccessViewer(QWidget):
    """Widget for viewing files accessed by a process."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._files = []
        self._file_history = []
        self._category_stats = defaultdict(int)
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # Header with stats
        header = QFrame()
        header.setStyleSheet("""
            QFrame {
                background-color: #252526;
                border: 1px solid #3c3c3c;
                border-radius: 6px;
            }
        """)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(12, 8, 12, 8)
        
        self.files_label = QLabel("📁 Open files: 0")
        self.files_label.setStyleSheet("color: #569cd6; font-weight: 600;")
        header_layout.addWidget(self.files_label)
        
        self.history_label = QLabel("📊 Total accessed: 0")
        self.history_label.setStyleSheet("color: #4ec9b0; font-weight: 600;")
        header_layout.addWidget(self.history_label)
        
        self.db_label = QLabel("🗄️ Database: 0")
        self.db_label.setStyleSheet("color: #dcdcaa; font-weight: 600;")
        header_layout.addWidget(self.db_label)
        
        header_layout.addStretch()
        
        self.clear_btn = QPushButton("🗑 Clear")
        self.clear_btn.setFixedHeight(28)
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self.clear)
        self.clear_btn.setStyleSheet("""
            QPushButton {
                background-color: #333337;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                color: #808080;
                padding: 0 12px;
            }
            QPushButton:hover {
                background-color: #3c3c40;
            }
        """)
        header_layout.addWidget(self.clear_btn)
        
        layout.addWidget(header)
        
        # Tabs
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #3c3c3c;
                background-color: #1a1a1a;
                border-radius: 6px;
            }
            QTabBar::tab {
                background-color: #252526;
                color: #808080;
                padding: 6px 16px;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border-bottom: 2px solid #569cd6;
            }
        """)
        
        # Active files table
        self.active_table = self._create_table()
        self.tabs.addTab(self.active_table, "📂 Open Now")
        
        # History table
        self.history_table = self._create_table()
        self.tabs.addTab(self.history_table, "📜 History")
        
        # By category tree
        self.category_tree = self._create_category_tree()
        self.tabs.addTab(self.category_tree, "📊 By Category")
        
        layout.addWidget(self.tabs, 1)
    
    def _create_table(self) -> QTableWidget:
        """Create a file table."""
        table = QTableWidget()
        table.setColumnCount(5)
        table.setHorizontalHeaderLabels(["Type", "File", "Path", "Mode", "Time"])
        
        table.setStyleSheet("""
            QTableWidget {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border: none;
                gridline-color: #2d2d30;
                font-size: 11px;
            }
            QTableWidget::item {
                padding: 4px 8px;
            }
            QTableWidget::item:selected {
                background-color: #264f78;
            }
            QHeaderView::section {
                background-color: #252526;
                color: #808080;
                padding: 6px;
                border: none;
                border-bottom: 2px solid #569cd6;
                font-weight: 600;
            }
        """)
        
        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        
        table.verticalHeader().setVisible(False)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        
        return table
    
    def _create_category_tree(self) -> QTreeWidget:
        """Create category tree."""
        tree = QTreeWidget()
        tree.setHeaderLabels(["Category", "Count", "Files"])
        
        tree.setStyleSheet("""
            QTreeWidget {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border: none;
            }
            QTreeWidget::item {
                padding: 4px;
            }
            QTreeWidget::item:selected {
                background-color: #264f78;
            }
            QHeaderView::section {
                background-color: #252526;
                color: #808080;
                padding: 6px;
                border: none;
                border-bottom: 2px solid #4ec9b0;
                font-weight: 600;
            }
        """)
        
        header = tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        
        return tree
    
    def update_files(self, current_files: list, all_history: list = None):
        """Update the file display."""
        self._files = current_files
        if all_history:
            self._file_history = all_history
        
        # Update active table
        self.active_table.setRowCount(len(current_files))
        db_count = 0
        
        for row, f in enumerate(current_files):
            category = self._get_category(f.extension if hasattr(f, 'extension') else '')
            icon = CATEGORY_ICONS.get(category, "📁")
            
            if category == "database":
                db_count += 1
            
            self._category_stats[category] += 1
            
            self.active_table.setItem(row, 0, QTableWidgetItem(icon))
            
            filename = f.filename if hasattr(f, 'filename') else f.path.split('\\')[-1]
            name_item = QTableWidgetItem(filename)
            name_item.setToolTip(f.path)
            self.active_table.setItem(row, 1, name_item)
            
            self.active_table.setItem(row, 2, QTableWidgetItem(f.path))
            
            mode = f.mode if hasattr(f, 'mode') else 'r'
            mode_item = QTableWidgetItem(mode.upper())
            if 'w' in mode.lower():
                mode_item.setForeground(QColor("#ce9178"))
            self.active_table.setItem(row, 3, mode_item)
            
            time_str = f.timestamp.strftime("%H:%M:%S") if hasattr(f, 'timestamp') else ""
            self.active_table.setItem(row, 4, QTableWidgetItem(time_str))
        
        # Update stats
        self.files_label.setText(f"📁 Open files: {len(current_files)}")
        self.history_label.setText(f"📊 Total accessed: {len(self._file_history)}")
        self.db_label.setText(f"🗄️ Database: {db_count}")
        
        # Update history if provided
        if all_history:
            self._update_history_table()
            self._update_category_tree()
    
    def _update_history_table(self):
        """Update the history table."""
        # Show last 100 entries
        history = self._file_history[-100:]
        self.history_table.setRowCount(len(history))
        
        for row, f in enumerate(reversed(history)):
            category = self._get_category(f.extension if hasattr(f, 'extension') else '')
            icon = CATEGORY_ICONS.get(category, "📁")
            
            self.history_table.setItem(row, 0, QTableWidgetItem(icon))
            
            filename = f.filename if hasattr(f, 'filename') else f.path.split('\\')[-1]
            self.history_table.setItem(row, 1, QTableWidgetItem(filename))
            self.history_table.setItem(row, 2, QTableWidgetItem(f.path))
            
            mode = f.mode if hasattr(f, 'mode') else 'r'
            self.history_table.setItem(row, 3, QTableWidgetItem(mode.upper()))
            
            time_str = f.timestamp.strftime("%H:%M:%S") if hasattr(f, 'timestamp') else ""
            self.history_table.setItem(row, 4, QTableWidgetItem(time_str))
    
    def _update_category_tree(self):
        """Update the category tree."""
        self.category_tree.clear()
        
        # Group by category
        by_category = defaultdict(list)
        for f in self._file_history:
            category = self._get_category(f.extension if hasattr(f, 'extension') else '')
            by_category[category].append(f)
        
        for category, files in sorted(by_category.items(), key=lambda x: -len(x[1])):
            icon = CATEGORY_ICONS.get(category, "📁")
            
            parent = QTreeWidgetItem([
                f"{icon} {category.title()}",
                str(len(files)),
                ""
            ])
            
            # Add children (unique files)
            unique_paths = set()
            for f in files:
                if f.path not in unique_paths:
                    unique_paths.add(f.path)
                    filename = f.filename if hasattr(f, 'filename') else f.path.split('\\')[-1]
                    child = QTreeWidgetItem(["", "", filename])
                    child.setToolTip(2, f.path)
                    parent.addChild(child)
            
            self.category_tree.addTopLevelItem(parent)
    
    def _get_category(self, extension: str) -> str:
        """Get file category from extension."""
        ext = extension.lower()
        categories = {
            "document": [".doc", ".docx", ".pdf", ".txt", ".rtf", ".odt", ".xls", ".xlsx"],
            "code": [".py", ".js", ".ts", ".java", ".cpp", ".c", ".h", ".cs"],
            "config": [".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf"],
            "database": [".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".sql"],
            "image": [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg"],
            "log": [".log", ".logs"],
            "executable": [".exe", ".dll", ".so", ".sys"],
        }
        for cat, exts in categories.items():
            if ext in exts:
                return cat
        return "other"
    
    def clear(self):
        """Clear all data."""
        self.active_table.setRowCount(0)
        self.history_table.setRowCount(0)
        self.category_tree.clear()
        self._files = []
        self._file_history = []
        self._category_stats.clear()
        self.files_label.setText("📁 Open files: 0")
        self.history_label.setText("📊 Total accessed: 0")
        self.db_label.setText("🗄️ Database: 0")


