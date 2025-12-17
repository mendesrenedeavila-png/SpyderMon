"""
Reverse Engineering Analysis Widget - Unified view for RE tools
Combines Packer Detection, Anti-Analysis Detection, and Disassembly
"""

from typing import Optional
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTabWidget, QTableWidget,
    QTableWidgetItem, QHeaderView, QPushButton, QLabel, QGroupBox,
    QTextEdit, QProgressBar, QFileDialog, QMessageBox, QSplitter
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QFont, QColor, QBrush
from loguru import logger

# Import analysis modules
try:
    from spydermon.utils.packer_detector import PackerDetector, PackerDetectionResult
    HAS_PACKER = True
except ImportError:
    HAS_PACKER = False

try:
    from spydermon.utils.anti_analysis import AntiAnalysisDetector, AntiAnalysisReport
    HAS_ANTI = True
except ImportError:
    HAS_ANTI = False

try:
    from spydermon.gui.widgets.disasm_viewer import DisasmViewer
    HAS_DISASM_VIEWER = True
except ImportError:
    HAS_DISASM_VIEWER = False


class AnalysisWorker(QThread):
    """Background worker for analysis tasks."""
    finished = pyqtSignal(object)
    error = pyqtSignal(str)
    
    def __init__(self, analyzer, file_path: str):
        super().__init__()
        self._analyzer = analyzer
        self._file_path = file_path
    
    def run(self):
        try:
            result = self._analyzer.analyze(self._file_path)
            self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))


class ReverseEngineeringWidget(QWidget):
    """
    Unified reverse engineering analysis widget.
    
    Provides:
    - Packer/Protector detection
    - Anti-Debug/Anti-VM detection
    - Disassembly viewer (if available)
    - MITRE ATT&CK mapping
    """
    
    analysis_complete = pyqtSignal(str)  # Emits file path when analysis done
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._current_file: str = ""
        self._packer_detector = PackerDetector() if HAS_PACKER else None
        self._anti_detector = AntiAnalysisDetector() if HAS_ANTI else None
        self._packer_result: Optional[PackerDetectionResult] = None
        self._anti_result: Optional[AntiAnalysisReport] = None
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        
        # Header
        header = QHBoxLayout()
        
        self.file_label = QLabel("No file loaded")
        self.file_label.setStyleSheet("font-weight: bold; font-size: 12px;")
        header.addWidget(self.file_label)
        
        header.addStretch()
        
        load_btn = QPushButton("📂 Load PE File")
        load_btn.clicked.connect(self._load_file)
        header.addWidget(load_btn)
        
        analyze_btn = QPushButton("🔍 Analyze")
        analyze_btn.clicked.connect(self._run_analysis)
        header.addWidget(analyze_btn)
        
        layout.addLayout(header)
        
        # Progress bar
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        layout.addWidget(self.progress)
        
        # Tab widget for different analysis views
        self.tabs = QTabWidget()
        
        # Packer Detection Tab
        self.packer_tab = self._create_packer_tab()
        self.tabs.addTab(self.packer_tab, "🔒 Packer Detection")
        
        # Anti-Analysis Tab
        self.anti_tab = self._create_anti_analysis_tab()
        self.tabs.addTab(self.anti_tab, "🛡️ Anti-Analysis")
        
        # Disassembly Tab
        if HAS_DISASM_VIEWER:
            self.disasm_viewer = DisasmViewer()
            self.tabs.addTab(self.disasm_viewer, "🔧 Disassembly")
        else:
            placeholder = QLabel("Disassembler not available.\nInstall capstone: pip install capstone")
            placeholder.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.tabs.addTab(placeholder, "🔧 Disassembly")
        
        layout.addWidget(self.tabs)
    
    def _create_packer_tab(self) -> QWidget:
        """Create packer detection tab."""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # Summary
        summary_group = QGroupBox("Detection Summary")
        summary_layout = QHBoxLayout(summary_group)
        
        self.packer_status = QLabel("Not analyzed")
        self.packer_status.setFont(QFont("Consolas", 11))
        summary_layout.addWidget(self.packer_status)
        
        summary_layout.addStretch()
        
        self.packer_confidence = QLabel("")
        summary_layout.addWidget(self.packer_confidence)
        
        layout.addWidget(summary_group)
        
        # Splitter for sections and indicators
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Sections table
        sections_group = QGroupBox("Sections Analysis")
        sections_layout = QVBoxLayout(sections_group)
        
        self.sections_table = QTableWidget()
        self.sections_table.setColumnCount(5)
        self.sections_table.setHorizontalHeaderLabels([
            "Name", "Size", "Entropy", "RWX", "Status"
        ])
        self.sections_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.sections_table.setFont(QFont("Consolas", 9))
        sections_layout.addWidget(self.sections_table)
        
        splitter.addWidget(sections_group)
        
        # Indicators
        indicators_group = QGroupBox("Detection Indicators")
        indicators_layout = QVBoxLayout(indicators_group)
        
        self.packer_indicators = QTextEdit()
        self.packer_indicators.setReadOnly(True)
        self.packer_indicators.setFont(QFont("Consolas", 9))
        indicators_layout.addWidget(self.packer_indicators)
        
        splitter.addWidget(indicators_group)
        
        layout.addWidget(splitter)
        
        # Unpacker hint
        self.unpacker_hint = QLabel("")
        self.unpacker_hint.setStyleSheet("""
            QLabel {
                background-color: #2d4a2d;
                color: #90EE90;
                padding: 8px;
                border-radius: 4px;
            }
        """)
        self.unpacker_hint.setVisible(False)
        layout.addWidget(self.unpacker_hint)
        
        return widget
    
    def _create_anti_analysis_tab(self) -> QWidget:
        """Create anti-analysis detection tab."""
        widget = QWidget()
        layout = QVBoxLayout(widget)
        
        # Summary
        summary_group = QGroupBox("Analysis Summary")
        summary_layout = QHBoxLayout(summary_group)
        
        self.anti_status = QLabel("Not analyzed")
        self.anti_status.setFont(QFont("Consolas", 11))
        summary_layout.addWidget(self.anti_status)
        
        summary_layout.addStretch()
        
        self.risk_score_label = QLabel("")
        summary_layout.addWidget(self.risk_score_label)
        
        layout.addWidget(summary_group)
        
        # Techniques table
        techniques_group = QGroupBox("Detected Techniques")
        techniques_layout = QVBoxLayout(techniques_group)
        
        self.techniques_table = QTableWidget()
        self.techniques_table.setColumnCount(5)
        self.techniques_table.setHorizontalHeaderLabels([
            "Name", "Category", "MITRE", "Confidence", "Description"
        ])
        self.techniques_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.techniques_table.setFont(QFont("Consolas", 9))
        self.techniques_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        techniques_layout.addWidget(self.techniques_table)
        
        layout.addWidget(techniques_group)
        
        # Recommendations and MITRE
        bottom_splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Recommendations
        rec_group = QGroupBox("Recommendations")
        rec_layout = QVBoxLayout(rec_group)
        self.recommendations_text = QTextEdit()
        self.recommendations_text.setReadOnly(True)
        self.recommendations_text.setFont(QFont("Consolas", 9))
        rec_layout.addWidget(self.recommendations_text)
        bottom_splitter.addWidget(rec_group)
        
        # MITRE Techniques
        mitre_group = QGroupBox("MITRE ATT&CK")
        mitre_layout = QVBoxLayout(mitre_group)
        self.mitre_text = QTextEdit()
        self.mitre_text.setReadOnly(True)
        self.mitre_text.setFont(QFont("Consolas", 9))
        self.mitre_text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a2e;
                color: #e94560;
            }
        """)
        mitre_layout.addWidget(self.mitre_text)
        bottom_splitter.addWidget(mitre_group)
        
        layout.addWidget(bottom_splitter)
        
        return widget
    
    def _load_file(self):
        """Load PE file for analysis."""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Open PE File", "",
            "Executables (*.exe *.dll *.sys *.ocx);;All Files (*.*)"
        )
        if file_path:
            self._current_file = file_path
            self.file_label.setText(f"📄 {file_path}")
            self._run_analysis()
    
    def load_file(self, file_path: str):
        """Load file programmatically."""
        self._current_file = file_path
        self.file_label.setText(f"📄 {file_path}")
    
    def _run_analysis(self):
        """Run all analyses on current file."""
        if not self._current_file:
            QMessageBox.warning(self, "No File", "Please load a PE file first.")
            return
        
        self.progress.setVisible(True)
        self.progress.setValue(0)
        
        # Run packer detection
        if self._packer_detector:
            self.progress.setValue(25)
            self._packer_result = self._packer_detector.analyze(self._current_file)
            self._update_packer_ui()
        
        # Run anti-analysis detection
        if self._anti_detector:
            self.progress.setValue(50)
            self._anti_result = self._anti_detector.analyze(self._current_file)
            self._update_anti_ui()
        
        # Load into disassembler
        if HAS_DISASM_VIEWER and hasattr(self, 'disasm_viewer'):
            self.progress.setValue(75)
            self.disasm_viewer._analyze_file(self._current_file)
        
        self.progress.setValue(100)
        self.progress.setVisible(False)
        
        self.analysis_complete.emit(self._current_file)
    
    def _update_packer_ui(self):
        """Update packer detection UI."""
        if not self._packer_result:
            return
        
        result = self._packer_result
        
        # Status
        if result.detected:
            status = f"⚠️ PACKED: {result.packer_name}"
            self.packer_status.setStyleSheet("color: #ff6b6b;")
        else:
            status = "✅ Not packed (or unknown packer)"
            self.packer_status.setStyleSheet("color: #69db7c;")
        
        self.packer_status.setText(status)
        
        # Confidence
        conf_percent = int(result.confidence * 100)
        self.packer_confidence.setText(f"Confidence: {conf_percent}%")
        
        # Sections
        self.sections_table.setRowCount(len(result.sections))
        for row, sec in enumerate(result.sections):
            self.sections_table.setItem(row, 0, QTableWidgetItem(sec.name))
            self.sections_table.setItem(row, 1, QTableWidgetItem(f"{sec.raw_size:,}"))
            
            entropy_item = QTableWidgetItem(f"{sec.entropy:.2f}")
            if sec.entropy > 7.5:
                entropy_item.setForeground(QBrush(QColor(0xFF, 0x6B, 0x6B)))
            elif sec.entropy > 7.0:
                entropy_item.setForeground(QBrush(QColor(0xFF, 0xA0, 0x00)))
            self.sections_table.setItem(row, 2, entropy_item)
            
            rwx = ""
            if sec.is_executable:
                rwx += "X"
            if sec.is_writable:
                rwx += "W"
            self.sections_table.setItem(row, 3, QTableWidgetItem(rwx))
            
            status = "⚠️ Suspicious" if sec.is_suspicious else "✓ Normal"
            status_item = QTableWidgetItem(status)
            if sec.is_suspicious:
                status_item.setForeground(QBrush(QColor(0xFF, 0x6B, 0x6B)))
            self.sections_table.setItem(row, 4, status_item)
        
        # Indicators
        if result.indicators:
            self.packer_indicators.setPlainText('\n'.join(f"• {i}" for i in result.indicators))
        else:
            self.packer_indicators.setPlainText("No indicators found")
        
        # Unpacker hint
        if result.unpacker_hint:
            self.unpacker_hint.setText(f"💡 Unpacker hint: {result.unpacker_hint}")
            self.unpacker_hint.setVisible(True)
        else:
            self.unpacker_hint.setVisible(False)
    
    def _update_anti_ui(self):
        """Update anti-analysis UI."""
        if not self._anti_result:
            return
        
        result = self._anti_result
        
        # Status
        self.anti_status.setText(result.summary.split('\n')[0])
        
        # Risk score
        score = result.risk_score
        if score >= 70:
            color = "#ff6b6b"
            label = "HIGH RISK"
        elif score >= 40:
            color = "#ffa000"
            label = "MEDIUM RISK"
        else:
            color = "#69db7c"
            label = "LOW RISK"
        
        self.risk_score_label.setText(f"Risk Score: {score:.0f}/100 ({label})")
        self.risk_score_label.setStyleSheet(f"color: {color}; font-weight: bold;")
        
        # Techniques table
        techniques = result.techniques
        self.techniques_table.setRowCount(len(techniques))
        
        for row, tech in enumerate(techniques):
            self.techniques_table.setItem(row, 0, QTableWidgetItem(tech.name))
            self.techniques_table.setItem(row, 1, QTableWidgetItem(tech.category.value))
            
            mitre = tech.mitre.value.split(' - ')[0] if tech.mitre else ""
            self.techniques_table.setItem(row, 2, QTableWidgetItem(mitre))
            
            conf_item = QTableWidgetItem(f"{tech.confidence:.0%}")
            if tech.confidence >= 0.8:
                conf_item.setForeground(QBrush(QColor(0xFF, 0x6B, 0x6B)))
            self.techniques_table.setItem(row, 3, conf_item)
            
            self.techniques_table.setItem(row, 4, QTableWidgetItem(tech.description))
        
        # Recommendations
        if result.recommendations:
            self.recommendations_text.setPlainText('\n'.join(f"• {r}" for r in result.recommendations))
        else:
            self.recommendations_text.setPlainText("No specific recommendations")
        
        # MITRE
        if result.mitre_techniques:
            self.mitre_text.setPlainText('\n'.join(result.mitre_techniques))
        else:
            self.mitre_text.setPlainText("No MITRE techniques mapped")
    
    def get_packer_result(self) -> Optional[PackerDetectionResult]:
        """Get packer detection result."""
        return self._packer_result
    
    def get_anti_result(self) -> Optional[AntiAnalysisReport]:
        """Get anti-analysis result."""
        return self._anti_result


