"""
YARA Scanner Widget - UI for YARA rule scanning
Scan files for malware patterns using YARA rules
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QTableWidget, QTableWidgetItem, QHeaderView,
    QGroupBox, QMessageBox, QTextEdit, QSplitter, QFileDialog,
    QTreeWidget, QTreeWidgetItem, QDialog, QDialogButtonBox
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QFont, QColor

import os
from typing import Optional

# Import YARA scanner
try:
    from spydermon.utils.yara_scanner import YaraScanner, YaraScanResult, YaraMatch
    HAS_YARA_SCANNER = True
except ImportError:
    HAS_YARA_SCANNER = False


class YaraScanWorker(QThread):
    """Background worker for YARA scanning."""
    
    finished = pyqtSignal(object)  # YaraScanResult
    
    def __init__(self, scanner: 'YaraScanner', file_path: str):
        super().__init__()
        self.scanner = scanner
        self.file_path = file_path
    
    def run(self):
        result = self.scanner.scan_file(self.file_path)
        self.finished.emit(result)


class RuleEditorDialog(QDialog):
    """Dialog to create/edit YARA rules."""
    
    def __init__(self, name: str = "", source: str = "", parent=None):
        super().__init__(parent)
        self.setWindowTitle("YARA Rule Editor")
        self.setMinimumSize(600, 500)
        self._setup_ui(name, source)
    
    def _setup_ui(self, name: str, source: str):
        layout = QVBoxLayout(self)
        layout.setSpacing(12)
        
        # Name input
        name_layout = QHBoxLayout()
        name_label = QLabel("Rule Name:")
        name_label.setStyleSheet("color: #9898a8;")
        name_layout.addWidget(name_label)
        
        from PyQt6.QtWidgets import QLineEdit
        self.name_input = QLineEdit()
        self.name_input.setText(name)
        self.name_input.setPlaceholderText("my_rule")
        self.name_input.setStyleSheet("""
            QLineEdit {
                background: #252535;
                border: 1px solid #3a3a4a;
                border-radius: 4px;
                padding: 6px;
                color: #e4e4e4;
            }
        """)
        name_layout.addWidget(self.name_input)
        layout.addLayout(name_layout)
        
        # Rule source editor
        source_label = QLabel("Rule Source:")
        source_label.setStyleSheet("color: #9898a8;")
        layout.addWidget(source_label)
        
        self.source_edit = QTextEdit()
        self.source_edit.setPlainText(source or self._get_template())
        self.source_edit.setStyleSheet("""
            QTextEdit {
                background: #1e1e2e;
                border: 1px solid #3a3a4a;
                border-radius: 4px;
                color: #d4d4d4;
                font-family: 'Consolas', 'Monaco', monospace;
                font-size: 12px;
            }
        """)
        layout.addWidget(self.source_edit)
        
        # Buttons
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
    
    def _get_template(self) -> str:
        return '''rule MyRule {
    meta:
        description = "Description here"
        author = "Your name"
        severity = "low"  // low, medium, high
    
    strings:
        $s1 = "suspicious string" nocase
        $hex = { 4D 5A }  // MZ header
    
    condition:
        uint16(0) == 0x5A4D and any of them
}
'''
    
    def get_name(self) -> str:
        return self.name_input.text().strip()
    
    def get_source(self) -> str:
        return self.source_edit.toPlainText()


class YaraScannerWidget(QWidget):
    """YARA Scanner widget for malware detection."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._scanner: Optional[YaraScanner] = None
        self._current_file = ""
        self._worker: Optional[YaraScanWorker] = None
        self._init_scanner()
        self._setup_ui()
    
    def _init_scanner(self):
        """Initialize YARA scanner."""
        if HAS_YARA_SCANNER:
            self._scanner = YaraScanner()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)
        
        # Header
        header = QHBoxLayout()
        
        title = QLabel("🎯 YARA Scanner")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        title.setStyleSheet("color: #e4e4e4;")
        header.addWidget(title)
        
        # Status indicator
        if self._scanner and self._scanner.is_available:
            status = QLabel("✓ YARA Ready")
            status.setStyleSheet("color: #4ec9b0; font-size: 11px;")
        else:
            status = QLabel("⚠ YARA Not Installed")
            status.setStyleSheet("color: #e94560; font-size: 11px;")
            status.setToolTip("Install with: pip install yara-python")
        header.addWidget(status)
        
        header.addStretch()
        
        # New Rule button
        new_rule_btn = QPushButton("➕ New Rule")
        new_rule_btn.setStyleSheet("""
            QPushButton {
                background: #2d2d3a;
                border: 1px solid #3a3a4a;
                border-radius: 6px;
                padding: 6px 12px;
                color: #9898a8;
            }
            QPushButton:hover {
                background: #36364a;
                border-color: #569cd6;
            }
        """)
        new_rule_btn.clicked.connect(self._create_new_rule)
        header.addWidget(new_rule_btn)
        
        # Scan button
        self.scan_btn = QPushButton("🔍 Scan File")
        self.scan_btn.setStyleSheet("""
            QPushButton {
                background: #569cd6;
                border: none;
                border-radius: 6px;
                padding: 6px 16px;
                color: white;
                font-weight: bold;
            }
            QPushButton:hover {
                background: #4a8bc9;
            }
            QPushButton:disabled {
                background: #3a3a4a;
                color: #707080;
            }
        """)
        self.scan_btn.clicked.connect(self._scan_current_file)
        self.scan_btn.setEnabled(False)
        header.addWidget(self.scan_btn)
        
        layout.addLayout(header)
        
        # File info
        self.file_label = QLabel("No file selected")
        self.file_label.setStyleSheet("color: #707080; font-size: 11px;")
        layout.addWidget(self.file_label)
        
        # Splitter for rules and results
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Rules panel
        rules_group = QGroupBox("Available Rules")
        rules_group.setStyleSheet("""
            QGroupBox {
                color: #9898a8;
                border: 1px solid #3a3a4a;
                border-radius: 8px;
                margin-top: 8px;
                padding-top: 12px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
            }
        """)
        rules_layout = QVBoxLayout(rules_group)
        
        self.rules_tree = QTreeWidget()
        self.rules_tree.setHeaderLabels(["Rule File"])
        self.rules_tree.setStyleSheet("""
            QTreeWidget {
                background: #1e1e2e;
                border: none;
                color: #e4e4e4;
            }
            QTreeWidget::item:hover {
                background: #2a2a3a;
            }
            QTreeWidget::item:selected {
                background: #264f78;
            }
        """)
        self._load_rules_tree()
        rules_layout.addWidget(self.rules_tree)
        
        # Open rules folder button
        open_folder_btn = QPushButton("📁 Open Rules Folder")
        open_folder_btn.setStyleSheet("""
            QPushButton {
                background: #2d2d3a;
                border: 1px solid #3a3a4a;
                border-radius: 4px;
                padding: 4px 8px;
                color: #9898a8;
                font-size: 11px;
            }
            QPushButton:hover {
                background: #36364a;
            }
        """)
        open_folder_btn.clicked.connect(self._open_rules_folder)
        rules_layout.addWidget(open_folder_btn)
        
        splitter.addWidget(rules_group)
        
        # Results panel
        results_group = QGroupBox("Scan Results")
        results_group.setStyleSheet("""
            QGroupBox {
                color: #9898a8;
                border: 1px solid #3a3a4a;
                border-radius: 8px;
                margin-top: 8px;
                padding-top: 12px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
            }
        """)
        results_layout = QVBoxLayout(results_group)
        
        # Status
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: #9898a8; font-size: 11px;")
        results_layout.addWidget(self.status_label)
        
        # Results table
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(4)
        self.results_table.setHorizontalHeaderLabels(["Rule", "Severity", "Tags", "Description"])
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Interactive)
        self.results_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.results_table.setColumnWidth(0, 150)
        self.results_table.setColumnWidth(1, 80)
        self.results_table.setColumnWidth(2, 100)
        self.results_table.setAlternatingRowColors(True)
        self.results_table.setStyleSheet("""
            QTableWidget {
                background: #1e1e2e;
                border: none;
                gridline-color: #2a2a3a;
                color: #e4e4e4;
            }
            QTableWidget::item {
                padding: 6px;
            }
            QTableWidget::item:alternate {
                background: #252535;
            }
            QHeaderView::section {
                background: #2d2d3a;
                color: #9898a8;
                padding: 6px;
                border: none;
                border-bottom: 1px solid #3a3a4a;
            }
        """)
        results_layout.addWidget(self.results_table)
        
        splitter.addWidget(results_group)
        splitter.setSizes([250, 450])
        
        layout.addWidget(splitter)
    
    def _load_rules_tree(self):
        """Load available rules into tree."""
        self.rules_tree.clear()
        
        if not self._scanner:
            item = QTreeWidgetItem(["YARA not available"])
            item.setForeground(0, QColor("#e94560"))
            self.rules_tree.addTopLevelItem(item)
            return
        
        rules_dir = self._scanner.get_rules_dir()
        rules = self._scanner.get_available_rules()
        
        if not rules:
            item = QTreeWidgetItem(["No rules found"])
            item.setForeground(0, QColor("#707080"))
            self.rules_tree.addTopLevelItem(item)
            return
        
        for rule_path in rules:
            name = os.path.basename(rule_path)
            item = QTreeWidgetItem([name])
            item.setToolTip(0, rule_path)
            item.setForeground(0, QColor("#4ec9b0"))
            self.rules_tree.addTopLevelItem(item)
    
    def _open_rules_folder(self):
        """Open the rules folder in file explorer."""
        if self._scanner:
            rules_dir = self._scanner.get_rules_dir()
            os.makedirs(rules_dir, exist_ok=True)
            os.startfile(rules_dir)
    
    def _create_new_rule(self):
        """Create a new YARA rule."""
        dialog = RuleEditorDialog(parent=self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            name = dialog.get_name()
            source = dialog.get_source()
            
            if not name:
                QMessageBox.warning(self, "Error", "Please enter a rule name")
                return
            
            if self._scanner:
                try:
                    # Test compile
                    if self._scanner.add_rules_from_string(source, name):
                        # Save to file
                        path = self._scanner.save_custom_rule(name, source)
                        QMessageBox.information(self, "Success", f"Rule saved to:\n{path}")
                        self._load_rules_tree()
                    else:
                        QMessageBox.critical(self, "Error", "Failed to compile rule. Check syntax.")
                except Exception as e:
                    QMessageBox.critical(self, "Error", f"Error saving rule:\n{e}")
    
    def set_file(self, file_path: str):
        """Set the current file for scanning."""
        self._current_file = file_path
        if file_path:
            basename = os.path.basename(file_path)
            self.file_label.setText(f"📁 {basename}")
            self.scan_btn.setEnabled(self._scanner is not None)
        else:
            self.file_label.setText("No file selected")
            self.scan_btn.setEnabled(False)
    
    def _scan_current_file(self):
        """Scan current file with YARA rules."""
        if not self._current_file:
            QMessageBox.warning(self, "No File", "Please select a file first.")
            return
        
        if not self._scanner:
            QMessageBox.warning(self, "Not Available", "YARA scanner not available.")
            return
        
        # Load rules
        self._scanner.clear_rules()
        loaded = self._scanner.load_all_rules()
        
        if loaded == 0:
            QMessageBox.warning(self, "No Rules", "No YARA rules loaded.")
            return
        
        # Start scan
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("⏳ Scanning...")
        self.status_label.setText(f"Scanning with {loaded} rule files...")
        
        self._worker = YaraScanWorker(self._scanner, self._current_file)
        self._worker.finished.connect(self._on_scan_complete)
        self._worker.start()
    
    def _on_scan_complete(self, result: YaraScanResult):
        """Handle scan completion."""
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("🔍 Scan File")
        
        if result.error:
            self.status_label.setText(f"❌ Error: {result.error}")
            self.status_label.setStyleSheet("color: #e94560; font-size: 11px;")
            self.results_table.setRowCount(0)
            return
        
        if not result.has_matches:
            self.status_label.setText("✓ No matches found - file appears clean")
            self.status_label.setStyleSheet("color: #4ec9b0; font-size: 11px;")
            self.results_table.setRowCount(0)
            return
        
        # Show matches
        self.status_label.setText(f"⚠ {result.match_count} rule(s) matched!")
        self.status_label.setStyleSheet("color: #e94560; font-size: 11px;")
        
        self.results_table.setRowCount(len(result.matches))
        for i, match in enumerate(result.matches):
            # Rule name
            rule_item = QTableWidgetItem(match.rule)
            rule_item.setForeground(QColor("#ce9178"))
            self.results_table.setItem(i, 0, rule_item)
            
            # Severity
            severity = match.meta.get("severity", "unknown")
            sev_item = QTableWidgetItem(severity)
            if severity == "high":
                sev_item.setForeground(QColor("#e94560"))
            elif severity == "medium":
                sev_item.setForeground(QColor("#dcdcaa"))
            else:
                sev_item.setForeground(QColor("#4ec9b0"))
            self.results_table.setItem(i, 1, sev_item)
            
            # Tags
            tags = ", ".join(match.tags) if match.tags else "-"
            tags_item = QTableWidgetItem(tags)
            self.results_table.setItem(i, 2, tags_item)
            
            # Description
            desc = match.meta.get("description", "-")
            desc_item = QTableWidgetItem(desc)
            self.results_table.setItem(i, 3, desc_item)


