"""
Memory viewer widget for Cage
Shows strings extracted from process memory
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QPushButton, QLabel, QHeaderView, QFrame, QTextEdit, QTabWidget,
    QLineEdit, QComboBox
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from typing import List
from collections import defaultdict


# Category colors
CATEGORY_COLORS = {
    "url": "#569cd6",
    "path": "#4ec9b0",
    "email": "#dcdcaa",
    "sql": "#ce9178",
    "ip_address": "#9b59b6",
    "json": "#d7ba7d",
    "registry": "#c586c0",
    "text": "#d4d4d4",
}


class MemoryViewer(QWidget):
    """Widget for viewing strings extracted from process memory."""
    
    scan_requested = pyqtSignal()  # Signal to request memory scan
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._strings = []
        self._filtered_strings = []
        self._category_stats = defaultdict(int)
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # Header with stats and controls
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
        
        self.strings_label = QLabel("🔤 Strings: 0")
        self.strings_label.setStyleSheet("color: #569cd6; font-weight: 600;")
        header_layout.addWidget(self.strings_label)
        
        self.urls_label = QLabel("🌐 URLs: 0")
        self.urls_label.setStyleSheet("color: #4ec9b0; font-weight: 600;")
        header_layout.addWidget(self.urls_label)
        
        self.sql_label = QLabel("🗄️ SQL: 0")
        self.sql_label.setStyleSheet("color: #dcdcaa; font-weight: 600;")
        header_layout.addWidget(self.sql_label)
        
        header_layout.addStretch()
        
        # Filter
        filter_label = QLabel("Filter:")
        filter_label.setStyleSheet("color: #808080;")
        header_layout.addWidget(filter_label)
        
        self.category_filter = QComboBox()
        self.category_filter.addItems(["All", "URLs", "Paths", "SQL", "Emails", "IPs", "Text"])
        self.category_filter.currentTextChanged.connect(self._apply_filter)
        self.category_filter.setStyleSheet("""
            QComboBox {
                background-color: #333337;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                padding: 4px 8px;
                color: #d4d4d4;
                min-width: 80px;
            }
        """)
        header_layout.addWidget(self.category_filter)
        
        # Scan button
        self.scan_btn = QPushButton("🔍 Scan")
        self.scan_btn.setFixedHeight(28)
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self.scan_requested.emit)
        self.scan_btn.setStyleSheet("""
            QPushButton {
                background-color: #264f78;
                border: 1px solid #569cd6;
                border-radius: 4px;
                color: #9cdcfe;
                padding: 0 12px;
                font-weight: 600;
            }
            QPushButton:hover {
                background-color: #2d5a88;
            }
        """)
        header_layout.addWidget(self.scan_btn)
        
        # Clear button
        self.clear_btn = QPushButton("🗑")
        self.clear_btn.setFixedSize(28, 28)
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self.clear)
        self.clear_btn.setStyleSheet("""
            QPushButton {
                background-color: #333337;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                color: #808080;
            }
            QPushButton:hover {
                background-color: #3c3c40;
            }
        """)
        header_layout.addWidget(self.clear_btn)
        
        layout.addWidget(header)
        
        # Search bar
        search_frame = QFrame()
        search_frame.setStyleSheet("background: transparent;")
        search_layout = QHBoxLayout(search_frame)
        search_layout.setContentsMargins(0, 0, 0, 0)
        
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("🔎 Search in strings...")
        self.search_input.textChanged.connect(self._apply_filter)
        self.search_input.setStyleSheet("""
            QLineEdit {
                background-color: #1e1e1e;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                padding: 6px 10px;
                color: #d4d4d4;
            }
            QLineEdit:focus {
                border-color: #569cd6;
            }
        """)
        search_layout.addWidget(self.search_input)
        
        layout.addWidget(search_frame)
        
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
        
        # Strings table
        self.table = self._create_table()
        self.tabs.addTab(self.table, "🔤 Strings")
        
        # Raw text view
        self.text_view = self._create_text_view()
        self.tabs.addTab(self.text_view, "📝 Text")
        
        # Summary view
        self.summary_view = self._create_text_view()
        self.tabs.addTab(self.summary_view, "📊 Summary")
        
        layout.addWidget(self.tabs, 1)
    
    def _create_table(self) -> QTableWidget:
        """Create the strings table."""
        table = QTableWidget()
        table.setColumnCount(4)
        table.setHorizontalHeaderLabels(["Category", "Content", "Address", "Time"])
        
        table.setStyleSheet("""
            QTableWidget {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border: none;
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
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        
        table.verticalHeader().setVisible(False)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        
        return table
    
    def _create_text_view(self) -> QTextEdit:
        """Create a text view."""
        text = QTextEdit()
        text.setReadOnly(True)
        text.setFont(QFont("Cascadia Code", 10))
        text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #4ec9b0;
                border: none;
                padding: 8px;
            }
        """)
        return text
    
    def update_strings(self, strings: list):
        """Update with new strings."""
        self._strings.extend(strings)
        self._category_stats.clear()
        
        for s in self._strings:
            category = s.category if hasattr(s, 'category') else 'text'
            self._category_stats[category] += 1
        
        # Update stats
        self.strings_label.setText(f"🔤 Strings: {len(self._strings)}")
        self.urls_label.setText(f"🌐 URLs: {self._category_stats.get('url', 0)}")
        self.sql_label.setText(f"🗄️ SQL: {self._category_stats.get('sql', 0)}")
        
        self._apply_filter()
        self._update_text_view()
        self._update_summary()
    
    def _apply_filter(self):
        """Apply category and search filters."""
        category = self.category_filter.currentText()
        search = self.search_input.text().lower()
        
        # Map filter names to categories
        filter_map = {
            "All": None,
            "URLs": "url",
            "Paths": "path",
            "SQL": "sql",
            "Emails": "email",
            "IPs": "ip_address",
            "Text": "text",
        }
        
        cat_filter = filter_map.get(category)
        
        # Filter strings
        self._filtered_strings = []
        for s in self._strings:
            s_category = s.category if hasattr(s, 'category') else 'text'
            s_content = s.content if hasattr(s, 'content') else str(s)
            
            # Category filter
            if cat_filter and s_category != cat_filter:
                continue
            
            # Search filter
            if search and search not in s_content.lower():
                continue
            
            self._filtered_strings.append(s)
        
        # Update table
        self._update_table()
    
    def _update_table(self):
        """Update the strings table."""
        self.table.setRowCount(len(self._filtered_strings))
        
        for row, s in enumerate(self._filtered_strings):
            category = s.category if hasattr(s, 'category') else 'text'
            content = s.content if hasattr(s, 'content') else str(s)
            address = s.address if hasattr(s, 'address') else 0
            timestamp = s.timestamp if hasattr(s, 'timestamp') else None
            
            # Category with color
            cat_item = QTableWidgetItem(category.upper())
            color = CATEGORY_COLORS.get(category, "#d4d4d4")
            cat_item.setForeground(QColor(color))
            self.table.setItem(row, 0, cat_item)
            
            # Content
            content_item = QTableWidgetItem(content[:200])  # Limit display
            content_item.setToolTip(content)
            content_item.setForeground(QColor(color))
            self.table.setItem(row, 1, content_item)
            
            # Address
            addr_str = hex(address) if isinstance(address, int) else str(address)
            self.table.setItem(row, 2, QTableWidgetItem(addr_str))
            
            # Time
            time_str = timestamp.strftime("%H:%M:%S") if timestamp else ""
            self.table.setItem(row, 3, QTableWidgetItem(time_str))
    
    def _update_text_view(self):
        """Update the raw text view."""
        lines = []
        for s in self._filtered_strings[-100:]:  # Last 100
            content = s.content if hasattr(s, 'content') else str(s)
            lines.append(content)
        self.text_view.setText("\n".join(lines))
    
    def _update_summary(self):
        """Update the summary view."""
        lines = []
        lines.append("=" * 50)
        lines.append("MEMORY ANALYSIS")
        lines.append("=" * 50)
        lines.append("")
        lines.append(f"Total strings: {len(self._strings)}")
        lines.append("")
        
        lines.append("-" * 50)
        lines.append("BY CATEGORY:")
        lines.append("-" * 50)
        for cat, count in sorted(self._category_stats.items(), key=lambda x: -x[1]):
            lines.append(f"  {cat:15s}: {count}")
        
        # Interesting findings
        lines.append("")
        lines.append("-" * 50)
        lines.append("INTERESTING FINDINGS:")
        lines.append("-" * 50)
        
        # URLs
        urls = [s for s in self._strings if hasattr(s, 'category') and s.category == 'url']
        if urls:
            lines.append(f"\nURLs found ({len(urls)}):")
            for u in urls[:10]:
                lines.append(f"  - {u.content}")
        
        # SQL
        sqls = [s for s in self._strings if hasattr(s, 'category') and s.category == 'sql']
        if sqls:
            lines.append(f"\nSQL queries ({len(sqls)}):")
            for q in sqls[:5]:
                lines.append(f"  - {q.content[:80]}...")
        
        # Paths
        paths = [s for s in self._strings if hasattr(s, 'category') and s.category == 'path']
        if paths:
            lines.append(f"\nFile paths ({len(paths)}):")
            for p in paths[:10]:
                lines.append(f"  - {p.content}")
        
        self.summary_view.setText("\n".join(lines))
    
    def clear(self):
        """Clear all data."""
        self.table.setRowCount(0)
        self.text_view.clear()
        self.summary_view.clear()
        self._strings = []
        self._filtered_strings = []
        self._category_stats.clear()
        self.strings_label.setText("🔤 Strings: 0")
        self.urls_label.setText("🌐 URLs: 0")
        self.sql_label.setText("🗄️ SQL: 0")


