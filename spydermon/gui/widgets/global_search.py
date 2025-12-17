"""
Global Search - Search across all analysis data
Find IOCs, strings, imports across all tabs
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QLineEdit,
    QPushButton, QTableWidget, QTableWidgetItem, QHeaderView,
    QCheckBox, QGroupBox, QComboBox
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor

import re
from typing import List, Dict, Any, Optional
from dataclasses import dataclass


@dataclass
class SearchResult:
    """Single search result."""
    category: str  # strings, imports, logs, network, etc.
    content: str
    context: str  # additional context
    line_number: int = 0


class GlobalSearchDialog(QDialog):
    """Global search dialog to search across all analysis data."""
    
    result_selected = pyqtSignal(str, str)  # category, content
    
    def __init__(self, analysis_data: Dict[str, Any], parent=None):
        super().__init__(parent)
        self.analysis_data = analysis_data
        self.results: List[SearchResult] = []
        self.setWindowTitle("Global Search")
        self.setMinimumSize(700, 500)
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        
        # Header
        header = QLabel("🔍 Global Search")
        header.setStyleSheet("color: #569cd6; font-size: 16px; font-weight: bold;")
        layout.addWidget(header)
        
        # Search input
        search_layout = QHBoxLayout()
        
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search across all data (strings, imports, network, logs)...")
        self.search_input.setStyleSheet("""
            QLineEdit {
                background: #252535;
                border: 1px solid #3a3a4a;
                border-radius: 6px;
                padding: 10px;
                color: #e4e4e4;
                font-size: 13px;
            }
            QLineEdit:focus {
                border-color: #569cd6;
            }
        """)
        self.search_input.returnPressed.connect(self._do_search)
        search_layout.addWidget(self.search_input, 1)
        
        search_btn = QPushButton("Search")
        search_btn.setStyleSheet("""
            QPushButton {
                background: #569cd6;
                border: none;
                border-radius: 6px;
                padding: 10px 20px;
                color: white;
                font-weight: bold;
            }
            QPushButton:hover {
                background: #4a8bc9;
            }
        """)
        search_btn.clicked.connect(self._do_search)
        search_layout.addWidget(search_btn)
        
        layout.addLayout(search_layout)
        
        # Filters
        filter_layout = QHBoxLayout()
        
        filter_label = QLabel("Search in:")
        filter_label.setStyleSheet("color: #9898a8;")
        filter_layout.addWidget(filter_label)
        
        self.filter_strings = QCheckBox("Strings")
        self.filter_strings.setChecked(True)
        self.filter_strings.setStyleSheet("color: #e4e4e4;")
        filter_layout.addWidget(self.filter_strings)
        
        self.filter_imports = QCheckBox("Imports")
        self.filter_imports.setChecked(True)
        self.filter_imports.setStyleSheet("color: #e4e4e4;")
        filter_layout.addWidget(self.filter_imports)
        
        self.filter_network = QCheckBox("Network")
        self.filter_network.setChecked(True)
        self.filter_network.setStyleSheet("color: #e4e4e4;")
        filter_layout.addWidget(self.filter_network)
        
        self.filter_logs = QCheckBox("Logs")
        self.filter_logs.setChecked(True)
        self.filter_logs.setStyleSheet("color: #e4e4e4;")
        filter_layout.addWidget(self.filter_logs)
        
        self.case_sensitive = QCheckBox("Case Sensitive")
        self.case_sensitive.setStyleSheet("color: #e4e4e4;")
        filter_layout.addWidget(self.case_sensitive)
        
        self.regex_mode = QCheckBox("Regex")
        self.regex_mode.setStyleSheet("color: #e4e4e4;")
        filter_layout.addWidget(self.regex_mode)
        
        filter_layout.addStretch()
        layout.addLayout(filter_layout)
        
        # Results count
        self.results_label = QLabel("")
        self.results_label.setStyleSheet("color: #9898a8; font-size: 11px;")
        layout.addWidget(self.results_label)
        
        # Results table
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(3)
        self.results_table.setHorizontalHeaderLabels(["Category", "Match", "Context"])
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Fixed)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.results_table.setColumnWidth(0, 100)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setStyleSheet("""
            QTableWidget {
                background: #1e1e2e;
                border: 1px solid #3a3a4a;
                border-radius: 6px;
                gridline-color: #2a2a3a;
                color: #e4e4e4;
            }
            QTableWidget::item {
                padding: 6px;
            }
            QTableWidget::item:alternate {
                background: #252535;
            }
            QTableWidget::item:selected {
                background: #264f78;
            }
            QHeaderView::section {
                background: #2d2d3a;
                color: #9898a8;
                padding: 6px;
                border: none;
                border-bottom: 1px solid #3a3a4a;
            }
        """)
        self.results_table.doubleClicked.connect(self._on_result_double_clicked)
        layout.addWidget(self.results_table)
        
        # Close button
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        
        close_btn = QPushButton("Close")
        close_btn.setStyleSheet("""
            QPushButton {
                background: #2d2d3a;
                border: 1px solid #3a3a4a;
                border-radius: 6px;
                padding: 8px 16px;
                color: #9898a8;
            }
            QPushButton:hover {
                background: #36364a;
            }
        """)
        close_btn.clicked.connect(self.close)
        btn_layout.addWidget(close_btn)
        
        layout.addLayout(btn_layout)
    
    def _do_search(self):
        """Perform search across all data."""
        query = self.search_input.text().strip()
        if not query:
            return
        
        self.results.clear()
        self.results_table.setRowCount(0)
        
        case_sens = self.case_sensitive.isChecked()
        use_regex = self.regex_mode.isChecked()
        
        # Prepare pattern
        if use_regex:
            try:
                flags = 0 if case_sens else re.IGNORECASE
                pattern = re.compile(query, flags)
            except re.error:
                self.results_label.setText("❌ Invalid regex pattern")
                return
        else:
            pattern = None
        
        # Search strings
        if self.filter_strings.isChecked():
            strings = self.analysis_data.get("strings", [])
            for s in strings:
                if self._matches(s, query, pattern, case_sens):
                    self.results.append(SearchResult(
                        category="Strings",
                        content=s[:100],
                        context="Extracted from memory"
                    ))
        
        # Search imports
        if self.filter_imports.isChecked():
            imports = self.analysis_data.get("imports", [])
            for imp in imports:
                if isinstance(imp, dict):
                    dll = imp.get("dll", "")
                    for func in imp.get("functions", []):
                        if self._matches(func, query, pattern, case_sens):
                            self.results.append(SearchResult(
                                category="Import",
                                content=func,
                                context=f"from {dll}"
                            ))
                elif self._matches(str(imp), query, pattern, case_sens):
                    self.results.append(SearchResult(
                        category="Import",
                        content=str(imp),
                        context=""
                    ))
        
        # Search network
        if self.filter_network.isChecked():
            network = self.analysis_data.get("network", {})
            connections = network.get("connections", [])
            for conn in connections:
                ip = conn.get("remote_ip", "")
                host = conn.get("hostname", "")
                if self._matches(ip, query, pattern, case_sens) or \
                   self._matches(host, query, pattern, case_sens):
                    self.results.append(SearchResult(
                        category="Network",
                        content=f"{ip}:{conn.get('remote_port', '')}",
                        context=host
                    ))
        
        # Search logs
        if self.filter_logs.isChecked():
            logs = self.analysis_data.get("logs", [])
            for i, log in enumerate(logs):
                if self._matches(log, query, pattern, case_sens):
                    self.results.append(SearchResult(
                        category="Log",
                        content=log[:100],
                        context=f"Line {i+1}",
                        line_number=i+1
                    ))
        
        # Display results
        self._display_results()
    
    def _matches(self, text: str, query: str, pattern, case_sens: bool) -> bool:
        """Check if text matches query."""
        if pattern:
            return bool(pattern.search(text))
        if case_sens:
            return query in text
        return query.lower() in text.lower()
    
    def _display_results(self):
        """Display search results in table."""
        self.results_table.setRowCount(len(self.results))
        
        for i, result in enumerate(self.results):
            # Category
            cat_item = QTableWidgetItem(result.category)
            cat_item.setForeground(QColor("#569cd6"))
            self.results_table.setItem(i, 0, cat_item)
            
            # Match
            match_item = QTableWidgetItem(result.content)
            match_item.setForeground(QColor("#ce9178"))
            self.results_table.setItem(i, 1, match_item)
            
            # Context
            ctx_item = QTableWidgetItem(result.context)
            self.results_table.setItem(i, 2, ctx_item)
        
        self.results_label.setText(f"Found {len(self.results)} results")
    
    def _on_result_double_clicked(self):
        """Handle double click on result."""
        row = self.results_table.currentRow()
        if 0 <= row < len(self.results):
            result = self.results[row]
            self.result_selected.emit(result.category, result.content)


