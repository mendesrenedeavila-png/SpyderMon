"""
PE Analysis viewer widget for Cage
Shows comprehensive executable analysis with all PE details
"""

import os
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QPushButton, QLabel, QHeaderView, QFrame, QTextEdit, QTabWidget,
    QTreeWidget, QTreeWidgetItem, QGroupBox, QGridLayout, QScrollArea
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from typing import Optional
from loguru import logger

try:
    from spydermon.utils.pe_analyzer import PEAnalyzer, PEAnalysis
    HAS_PE_ANALYZER = True
except ImportError:
    HAS_PE_ANALYZER = False


class InfoGroup(QGroupBox):
    """Styled group box for information display."""
    
    def __init__(self, title: str, parent=None):
        super().__init__(title, parent)
        self.setStyleSheet("""
            QGroupBox {
                color: #569cd6;
                border: 1px solid #3c3c3c;
                border-radius: 6px;
                margin-top: 12px;
                padding-top: 8px;
                font-weight: 600;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px;
            }
        """)


class PEAnalysisViewer(QWidget):
    """Widget for viewing complete PE file analysis."""
    
    analyze_requested = pyqtSignal(str)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._analysis: Optional[PEAnalysis] = None
        self._analyzer = PEAnalyzer() if HAS_PE_ANALYZER else None
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # Header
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
        
        self.file_label = QLabel("📦 No file analyzed")
        self.file_label.setStyleSheet("color: #569cd6; font-weight: 600;")
        header_layout.addWidget(self.file_label)
        
        self.arch_label = QLabel("")
        self.arch_label.setStyleSheet("color: #4ec9b0;")
        header_layout.addWidget(self.arch_label)
        
        self.type_label = QLabel("")
        self.type_label.setStyleSheet("color: #dcdcaa;")
        header_layout.addWidget(self.type_label)
        
        header_layout.addStretch()
        
        self.analyze_btn = QPushButton("🔍 Analyze")
        self.analyze_btn.setFixedHeight(28)
        self.analyze_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.analyze_btn.setStyleSheet("""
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
        header_layout.addWidget(self.analyze_btn)
        
        layout.addWidget(header)
        
        if not HAS_PE_ANALYZER:
            no_pe = QLabel("⚠️ pefile not installed. Run: pip install pefile")
            no_pe.setStyleSheet("color: #ce9178; padding: 20px;")
            no_pe.setAlignment(Qt.AlignmentFlag.AlignCenter)
            layout.addWidget(no_pe, 1)
            return
        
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
                padding: 6px 12px;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
                margin-right: 2px;
                font-size: 11px;
            }
            QTabBar::tab:selected {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border-bottom: 2px solid #569cd6;
            }
        """)
        
        # Tab 1: Overview
        self.overview_tab = self._create_overview_tab()
        self.tabs.addTab(self.overview_tab, "📋 Overview")
        
        # Tab 2: Hashes & Security
        self.security_tab = self._create_security_tab()
        self.tabs.addTab(self.security_tab, "🔐 Security")
        
        # Tab 3: Imports
        self.imports_table = self._create_imports_table()
        self.tabs.addTab(self.imports_table, "📥 Imports")
        
        # Tab 4: Exports
        self.exports_table = self._create_exports_table()
        self.tabs.addTab(self.exports_table, "📤 Exports")
        
        # Tab 5: Sections
        self.sections_table = self._create_sections_table()
        self.tabs.addTab(self.sections_table, "📦 Sections")
        
        # Tab 6: Resources & Debug
        self.resources_tab = self._create_resources_tab()
        self.tabs.addTab(self.resources_tab, "📁 Resources")
        
        # Tab 7: Warnings
        self.warnings_text = self._create_warnings_view()
        self.tabs.addTab(self.warnings_text, "⚠️ Warnings")
        
        # Tab 8: Strings
        self.strings_text = self._create_strings_view()
        self.tabs.addTab(self.strings_text, "🔤 Strings")
        
        layout.addWidget(self.tabs, 1)
    
    def _create_overview_tab(self) -> QScrollArea:
        """Create overview tab with file info and version."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: #1a1a1a; }")
        
        widget = QWidget()
        layout = QGridLayout(widget)
        layout.setSpacing(12)
        layout.setContentsMargins(12, 12, 12, 12)
        
        # File info
        file_group = InfoGroup("📁 File")
        file_layout = QGridLayout(file_group)
        
        self.info_labels = {}
        info_items = [
            ("file_size", "Size"),
            ("file_type", "Type"),
            ("architecture", "Architecture"),
            ("timestamp", "Compilation"),
            ("subsystem", "Subsystem"),
            ("entry_point", "Entry Point"),
            ("image_base", "Image Base"),
            ("linker", "Linker Version"),
        ]
        
        for i, (key, label) in enumerate(info_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("-")
            val.setStyleSheet("color: #d4d4d4; font-size: 11px;")
            val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.info_labels[key] = val
            file_layout.addWidget(lbl, i, 0)
            file_layout.addWidget(val, i, 1)
        
        layout.addWidget(file_group, 0, 0)
        
        # Version info
        version_group = InfoGroup("📋 Version")
        version_layout = QGridLayout(version_group)
        
        self.version_labels = {}
        version_items = [
            ("company", "Company"),
            ("product", "Product"),
            ("description", "Description"),
            ("file_version", "File Version"),
            ("product_version", "Product Version"),
            ("original_name", "Original Name"),
            ("copyright", "Copyright"),
        ]
        
        for i, (key, label) in enumerate(version_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("-")
            val.setStyleSheet("color: #d4d4d4; font-size: 11px;")
            val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            val.setWordWrap(True)
            self.version_labels[key] = val
            version_layout.addWidget(lbl, i, 0)
            version_layout.addWidget(val, i, 1)
        
        layout.addWidget(version_group, 0, 1)
        
        # Stats
        stats_group = InfoGroup("📊 Statistics")
        stats_layout = QGridLayout(stats_group)
        
        self.stats_labels = {}
        stats_items = [
            ("sections", "Sections"),
            ("imports", "Imports"),
            ("exports", "Exports"),
            ("dlls", "DLLs"),
            ("resources", "Resources"),
        ]
        
        for i, (key, label) in enumerate(stats_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("0")
            val.setStyleSheet("color: #4ec9b0; font-size: 14px; font-weight: 600;")
            self.stats_labels[key] = val
            stats_layout.addWidget(lbl, i, 0)
            stats_layout.addWidget(val, i, 1)
        
        layout.addWidget(stats_group, 1, 0)
        
        # DLLs list
        dlls_group = InfoGroup("📚 Imported DLLs")
        dlls_layout = QVBoxLayout(dlls_group)
        
        self.dlls_list = QTextEdit()
        self.dlls_list.setReadOnly(True)
        self.dlls_list.setMaximumHeight(120)
        self.dlls_list.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a14;
                color: #4ec9b0;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                font-family: "Cascadia Code", monospace;
                font-size: 10px;
                padding: 4px;
            }
        """)
        dlls_layout.addWidget(self.dlls_list)
        
        layout.addWidget(dlls_group, 1, 1)
        
        scroll.setWidget(widget)
        return scroll
    
    def _create_security_tab(self) -> QScrollArea:
        """Create security and hashes tab."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: #1a1a1a; }")
        
        widget = QWidget()
        layout = QGridLayout(widget)
        layout.setSpacing(12)
        layout.setContentsMargins(12, 12, 12, 12)
        
        # Hashes
        hash_group = InfoGroup("🔑 Hashes")
        hash_layout = QGridLayout(hash_group)
        
        self.hash_labels = {}
        hash_items = [
            ("md5", "MD5"),
            ("sha1", "SHA1"),
            ("sha256", "SHA256"),
            ("imphash", "ImpHash"),
            ("rich_hash", "Rich Header"),
        ]
        
        for i, (key, label) in enumerate(hash_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("-")
            val.setStyleSheet("color: #ce9178; font-size: 10px; font-family: 'Cascadia Code', monospace;")
            val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.hash_labels[key] = val
            hash_layout.addWidget(lbl, i, 0)
            hash_layout.addWidget(val, i, 1)
        
        layout.addWidget(hash_group, 0, 0, 1, 2)
        
        # Security features
        security_group = InfoGroup("🛡️ Security Features")
        security_layout = QGridLayout(security_group)
        
        self.security_labels = {}
        security_items = [
            ("aslr", "ASLR (Dynamic Base)"),
            ("dep", "DEP/NX Compatible"),
            ("cfg", "Control Flow Guard"),
            ("seh", "SEH Protection"),
            ("high_entropy", "High Entropy VA"),
            ("authenticode", "Authenticode Signed"),
        ]
        
        for i, (key, label) in enumerate(security_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("❌ No")
            val.setStyleSheet("color: #e94560; font-size: 11px;")
            self.security_labels[key] = val
            security_layout.addWidget(lbl, i % 3, (i // 3) * 2)
            security_layout.addWidget(val, i % 3, (i // 3) * 2 + 1)
        
        layout.addWidget(security_group, 1, 0)
        
        # TLS & Overlay
        advanced_group = InfoGroup("🔧 Advanced")
        advanced_layout = QGridLayout(advanced_group)
        
        self.advanced_labels = {}
        advanced_items = [
            ("tls", "TLS Callbacks"),
            ("overlay", "Overlay Data"),
            ("packed", "Packed"),
            ("signed", "Signed"),
        ]
        
        for i, (key, label) in enumerate(advanced_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("-")
            val.setStyleSheet("color: #d4d4d4; font-size: 11px;")
            self.advanced_labels[key] = val
            advanced_layout.addWidget(lbl, i, 0)
            advanced_layout.addWidget(val, i, 1)
        
        layout.addWidget(advanced_group, 1, 1)
        
        # Debug info
        debug_group = InfoGroup("🐛 Debug")
        debug_layout = QGridLayout(debug_group)
        
        self.debug_labels = {}
        debug_items = [
            ("pdb", "PDB Path"),
            ("debug_type", "Type"),
            ("guid", "GUID"),
            ("age", "Age"),
        ]
        
        for i, (key, label) in enumerate(debug_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("-")
            val.setStyleSheet("color: #d4d4d4; font-size: 10px;")
            val.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            val.setWordWrap(True)
            self.debug_labels[key] = val
            debug_layout.addWidget(lbl, i, 0)
            debug_layout.addWidget(val, i, 1)
        
        layout.addWidget(debug_group, 2, 0, 1, 2)
        
        scroll.setWidget(widget)
        return scroll
    
    def _create_imports_table(self) -> QTableWidget:
        """Create imports table."""
        table = QTableWidget()
        table.setColumnCount(4)
        table.setHorizontalHeaderLabels(["DLL", "Function", "Ordinal", "Address"])
        self._style_table(table)
        
        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        
        return table
    
    def _create_exports_table(self) -> QTableWidget:
        """Create exports table."""
        table = QTableWidget()
        table.setColumnCount(3)
        table.setHorizontalHeaderLabels(["Name", "Ordinal", "Address"])
        self._style_table(table)
        
        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        
        return table
    
    def _create_sections_table(self) -> QTableWidget:
        """Create sections table."""
        table = QTableWidget()
        table.setColumnCount(6)
        table.setHorizontalHeaderLabels([
            "Name", "V.Address", "V.Size", "Raw Size", "Entropy", "Flags"
        ])
        self._style_table(table)
        
        header = table.horizontalHeader()
        for i in range(6):
            header.setSectionResizeMode(i, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        
        return table
    
    def _create_resources_tab(self) -> QScrollArea:
        """Create resources and manifest tab."""
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea { border: none; background: #1a1a1a; }")
        
        widget = QWidget()
        layout = QVBoxLayout(widget)
        layout.setSpacing(12)
        layout.setContentsMargins(12, 12, 12, 12)
        
        # Resources summary
        res_group = InfoGroup("📁 Resources")
        res_layout = QGridLayout(res_group)
        
        self.resource_labels = {}
        res_items = [
            ("icons", "Icons"),
            ("dialogs", "Dialogs"),
            ("strings", "Strings"),
            ("manifests", "Manifests"),
            ("total", "Total"),
        ]
        
        for i, (key, label) in enumerate(res_items):
            lbl = QLabel(f"{label}:")
            lbl.setStyleSheet("color: #808080; font-size: 11px;")
            val = QLabel("0")
            val.setStyleSheet("color: #4ec9b0; font-size: 12px;")
            self.resource_labels[key] = val
            res_layout.addWidget(lbl, 0, i * 2)
            res_layout.addWidget(val, 0, i * 2 + 1)
        
        layout.addWidget(res_group)
        
        # Manifest content
        manifest_group = InfoGroup("📜 Manifest")
        manifest_layout = QVBoxLayout(manifest_group)
        
        self.manifest_text = QTextEdit()
        self.manifest_text.setReadOnly(True)
        self.manifest_text.setStyleSheet("""
            QTextEdit {
                background-color: #0a0a14;
                color: #9cdcfe;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                font-family: "Cascadia Code", monospace;
                font-size: 10px;
                padding: 8px;
            }
        """)
        manifest_layout.addWidget(self.manifest_text)
        
        layout.addWidget(manifest_group)
        
        scroll.setWidget(widget)
        return scroll
    
    def _create_warnings_view(self) -> QTextEdit:
        """Create warnings view."""
        text = QTextEdit()
        text.setReadOnly(True)
        text.setFont(QFont("Cascadia Code", 11))
        text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #ce9178;
                border: none;
                padding: 12px;
            }
        """)
        return text
    
    def _create_strings_view(self) -> QTextEdit:
        """Create strings view."""
        text = QTextEdit()
        text.setReadOnly(True)
        text.setFont(QFont("Cascadia Code", 10))
        text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #4ec9b0;
                border: none;
                padding: 12px;
            }
        """)
        return text
    
    def _style_table(self, table: QTableWidget):
        """Apply table styling."""
        table.setStyleSheet("""
            QTableWidget {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border: none;
                font-size: 11px;
            }
            QTableWidget::item {
                padding: 4px;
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
        table.verticalHeader().setVisible(False)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
    
    def analyze_file(self, file_path: str):
        """Analyze a PE file."""
        if not self._analyzer:
            return
        
        analysis = self._analyzer.analyze(file_path)
        if analysis:
            self._analysis = analysis
            self._update_display()
    
    def _update_display(self):
        """Update all views with analysis data."""
        if not self._analysis:
            return
        
        a = self._analysis
        
        # Header
        file_name = os.path.basename(a.file_path)
        self.file_label.setText(f"📦 {file_name}")
        self.arch_label.setText(a.architecture)
        self.type_label.setText(a.file_type)
        
        # Overview - File info
        self.info_labels["file_size"].setText(f"{a.file_size:,} bytes")
        self.info_labels["file_type"].setText(a.file_type)
        self.info_labels["architecture"].setText(a.architecture)
        self.info_labels["timestamp"].setText(
            a.timestamp.strftime("%Y-%m-%d %H:%M:%S") if a.timestamp else "-"
        )
        self.info_labels["subsystem"].setText(a.subsystem)
        self.info_labels["entry_point"].setText(f"0x{a.entry_point:08X}")
        self.info_labels["image_base"].setText(f"0x{a.image_base:016X}")
        self.info_labels["linker"].setText(a.linker_version)
        
        # Version info
        v = a.version_info
        self.version_labels["company"].setText(v.company_name or "-")
        self.version_labels["product"].setText(v.product_name or "-")
        self.version_labels["description"].setText(v.file_description or "-")
        self.version_labels["file_version"].setText(v.file_version or "-")
        self.version_labels["product_version"].setText(v.product_version or "-")
        self.version_labels["original_name"].setText(v.original_filename or "-")
        self.version_labels["copyright"].setText(v.legal_copyright or "-")
        
        # Stats
        self.stats_labels["sections"].setText(str(len(a.sections)))
        self.stats_labels["imports"].setText(str(len(a.imports)))
        self.stats_labels["exports"].setText(str(len(a.exports)))
        self.stats_labels["dlls"].setText(str(len(a.imported_dlls)))
        self.stats_labels["resources"].setText(str(a.resource_info.total_resources))
        
        # DLLs
        self.dlls_list.setText("\n".join(sorted(a.imported_dlls)))
        
        # Security - Hashes
        h = a.hash_info
        self.hash_labels["md5"].setText(h.md5 or "-")
        self.hash_labels["sha1"].setText(h.sha1 or "-")
        self.hash_labels["sha256"].setText(h.sha256 or "-")
        self.hash_labels["imphash"].setText(h.imphash or "-")
        self.hash_labels["rich_hash"].setText(h.rich_hash or "-")
        
        # Security features
        s = a.security_info
        self._set_security_label("aslr", s.aslr)
        self._set_security_label("dep", s.dep)
        self._set_security_label("cfg", s.cfg)
        self._set_security_label("seh", s.seh)
        self._set_security_label("high_entropy", s.high_entropy_va)
        self._set_security_label("authenticode", s.authenticode)
        
        # Advanced
        self.advanced_labels["tls"].setText(
            f"✅ {len(a.tls_info.callbacks)} callback(s)" if a.tls_info.has_tls else "❌ No"
        )
        self.advanced_labels["overlay"].setText(
            f"✅ {a.overlay_info.size:,} bytes" if a.overlay_info.has_overlay else "❌ No"
        )
        self.advanced_labels["packed"].setText("⚠️ Yes" if a.is_packed else "✅ No")
        self.advanced_labels["signed"].setText("✅ Yes" if a.is_signed else "❌ No")
        
        # Debug
        d = a.debug_info
        self.debug_labels["pdb"].setText(d.pdb_path or "-")
        self.debug_labels["debug_type"].setText(d.debug_type or "-")
        self.debug_labels["guid"].setText(d.guid or "-")
        self.debug_labels["age"].setText(str(d.age) if d.age else "-")
        
        # Resources
        r = a.resource_info
        self.resource_labels["icons"].setText(str(r.icons))
        self.resource_labels["dialogs"].setText(str(r.dialogs))
        self.resource_labels["strings"].setText(str(r.strings))
        self.resource_labels["manifests"].setText(str(r.manifests))
        self.resource_labels["total"].setText(str(r.total_resources))
        self.manifest_text.setText(r.manifest_content or "No manifest found.")
        
        # Imports table
        self.imports_table.setRowCount(len(a.imports))
        for row, imp in enumerate(a.imports):
            self.imports_table.setItem(row, 0, QTableWidgetItem(imp.dll))
            
            func_item = QTableWidgetItem(imp.function)
            if self._is_suspicious_api(imp.function):
                func_item.setForeground(QColor("#ce9178"))
            self.imports_table.setItem(row, 1, func_item)
            
            self.imports_table.setItem(row, 2, QTableWidgetItem(str(imp.ordinal or "-")))
            self.imports_table.setItem(row, 3, QTableWidgetItem(f"0x{imp.address:08X}"))
        
        # Exports table
        self.exports_table.setRowCount(len(a.exports))
        for row, exp in enumerate(a.exports):
            self.exports_table.setItem(row, 0, QTableWidgetItem(exp.name))
            self.exports_table.setItem(row, 1, QTableWidgetItem(str(exp.ordinal)))
            self.exports_table.setItem(row, 2, QTableWidgetItem(f"0x{exp.address:08X}"))
        
        # Sections table
        self.sections_table.setRowCount(len(a.sections))
        for row, sec in enumerate(a.sections):
            self.sections_table.setItem(row, 0, QTableWidgetItem(sec.name))
            self.sections_table.setItem(row, 1, QTableWidgetItem(f"0x{sec.virtual_address:08X}"))
            self.sections_table.setItem(row, 2, QTableWidgetItem(f"0x{sec.virtual_size:08X}"))
            self.sections_table.setItem(row, 3, QTableWidgetItem(f"0x{sec.raw_size:08X}"))
            
            entropy_item = QTableWidgetItem(f"{sec.entropy:.2f}")
            if sec.entropy > 7.0:
                entropy_item.setForeground(QColor("#ce9178"))
            self.sections_table.setItem(row, 4, entropy_item)
            
            self.sections_table.setItem(row, 5, QTableWidgetItem(" | ".join(sec.characteristics)))
        
        # Warnings
        if a.warnings:
            self.warnings_text.setText("\n\n".join(a.warnings))
        else:
            self.warnings_text.setText("✅ No security warnings.")
        
        # Strings
        if a.interesting_strings:
            self.strings_text.setText("\n".join(a.interesting_strings))
        else:
            self.strings_text.setText("No interesting strings found.")
    
    def _set_security_label(self, key: str, enabled: bool):
        """Set security feature label."""
        lbl = self.security_labels[key]
        if enabled:
            lbl.setText("✅ Yes")
            lbl.setStyleSheet("color: #4ec9b0; font-size: 11px;")
        else:
            lbl.setText("❌ No")
            lbl.setStyleSheet("color: #e94560; font-size: 11px;")
    
    def _is_suspicious_api(self, func_name: str) -> bool:
        """Check if API is suspicious."""
        suspicious = [
            "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
            "IsDebuggerPresent", "VirtualProtect", "SetWindowsHookEx",
            "GetAsyncKeyState", "InternetOpen", "URLDownloadToFile"
        ]
        return func_name in suspicious


