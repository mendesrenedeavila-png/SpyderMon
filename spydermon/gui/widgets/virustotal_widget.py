"""
VirusTotal Widget - UI for VirusTotal integration
Display file reputation and detection results
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QLineEdit, QTableWidget, QTableWidgetItem,
    QHeaderView, QProgressBar, QGroupBox, QMessageBox,
    QDialog, QDialogButtonBox, QFormLayout, QTextEdit
)
from PyQt6.QtCore import Qt, pyqtSignal, QThread
from PyQt6.QtGui import QFont, QColor

import os
from typing import Optional

# Import VirusTotal client
try:
    from spydermon.utils.virustotal import VirusTotalClient, VTResult
    HAS_VT = True
except ImportError:
    HAS_VT = False


class VTWorker(QThread):
    """Background worker for VirusTotal queries."""
    
    finished = pyqtSignal(object)  # VTResult or None
    error = pyqtSignal(str)
    
    def __init__(self, client: 'VirusTotalClient', file_path: str):
        super().__init__()
        self.client = client
        self.file_path = file_path
    
    def run(self):
        try:
            result = self.client.check_file(self.file_path)
            self.finished.emit(result)
        except Exception as e:
            self.error.emit(str(e))


class APIKeyDialog(QDialog):
    """Dialog to configure VirusTotal API key."""
    
    def __init__(self, current_key: str = "", parent=None):
        super().__init__(parent)
        self.setWindowTitle("VirusTotal API Key")
        self.setMinimumWidth(450)
        self._setup_ui(current_key)
    
    def _setup_ui(self, current_key: str):
        layout = QVBoxLayout(self)
        layout.setSpacing(15)
        
        # Info
        info = QLabel(
            "Enter your VirusTotal API key.\n"
            "Get a free key at: https://www.virustotal.com/gui/my-apikey"
        )
        info.setStyleSheet("color: #9898a8;")
        info.setWordWrap(True)
        layout.addWidget(info)
        
        # API Key input
        form = QFormLayout()
        self.key_input = QLineEdit()
        self.key_input.setText(current_key)
        self.key_input.setPlaceholderText("Enter your API key...")
        self.key_input.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_input.setStyleSheet("""
            QLineEdit {
                background: #252535;
                border: 1px solid #3a3a4a;
                border-radius: 6px;
                padding: 8px 12px;
                color: #e4e4e4;
                font-family: monospace;
            }
        """)
        form.addRow("API Key:", self.key_input)
        layout.addLayout(form)
        
        # Show/hide button
        self.show_btn = QPushButton("Show")
        self.show_btn.setFixedWidth(60)
        self.show_btn.clicked.connect(self._toggle_visibility)
        
        # Buttons
        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        
        btn_layout = QHBoxLayout()
        btn_layout.addWidget(self.show_btn)
        btn_layout.addStretch()
        btn_layout.addWidget(buttons)
        layout.addLayout(btn_layout)
    
    def _toggle_visibility(self):
        if self.key_input.echoMode() == QLineEdit.EchoMode.Password:
            self.key_input.setEchoMode(QLineEdit.EchoMode.Normal)
            self.show_btn.setText("Hide")
        else:
            self.key_input.setEchoMode(QLineEdit.EchoMode.Password)
            self.show_btn.setText("Show")
    
    def get_key(self) -> str:
        return self.key_input.text().strip()


class RiskGauge(QFrame):
    """Visual risk score indicator."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._score = 0
        self._setup_ui()
    
    def _setup_ui(self):
        self.setStyleSheet("""
            RiskGauge {
                background: #1e1e2e;
                border: 1px solid #3a3a4a;
                border-radius: 10px;
            }
        """)
        self.setMinimumHeight(80)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 12, 15, 12)
        layout.setSpacing(8)
        
        # Header
        header = QHBoxLayout()
        title = QLabel("🎯 Risk Score")
        title.setStyleSheet("color: #9898a8; font-size: 12px;")
        header.addWidget(title)
        header.addStretch()
        
        self.score_label = QLabel("0/100")
        self.score_label.setStyleSheet("color: #4ec9b0; font-size: 14px; font-weight: bold;")
        header.addWidget(self.score_label)
        layout.addLayout(header)
        
        # Progress bar
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(12)
        self._update_bar_style(0)
        layout.addWidget(self.bar)
        
        # Status
        self.status_label = QLabel("No analysis yet")
        self.status_label.setStyleSheet("color: #707080; font-size: 11px;")
        layout.addWidget(self.status_label)
    
    def _update_bar_style(self, score: int):
        if score < 20:
            color = "#4ec9b0"  # Green
            status = "Clean"
        elif score < 50:
            color = "#dcdcaa"  # Yellow
            status = "Suspicious"
        elif score < 80:
            color = "#ce9178"  # Orange
            status = "Likely Malicious"
        else:
            color = "#e94560"  # Red
            status = "Malicious"
        
        self.bar.setStyleSheet(f"""
            QProgressBar {{
                background-color: #252535;
                border-radius: 6px;
                border: none;
            }}
            QProgressBar::chunk {{
                background: {color};
                border-radius: 6px;
            }}
        """)
        return status
    
    def set_score(self, positives: int, total: int):
        if total == 0:
            score = 0
        else:
            score = int((positives / total) * 100)
        
        self._score = score
        self.bar.setValue(score)
        self.score_label.setText(f"{positives}/{total}")
        
        status = self._update_bar_style(score)
        self.status_label.setText(status)
        self.status_label.setStyleSheet(f"color: {self._get_status_color(score)}; font-size: 11px;")
    
    def _get_status_color(self, score: int) -> str:
        if score < 20:
            return "#4ec9b0"
        elif score < 50:
            return "#dcdcaa"
        elif score < 80:
            return "#ce9178"
        else:
            return "#e94560"
    
    def reset(self):
        self._score = 0
        self.bar.setValue(0)
        self.score_label.setText("0/100")
        self.status_label.setText("No analysis yet")
        self.status_label.setStyleSheet("color: #707080; font-size: 11px;")
        self._update_bar_style(0)


class VirusTotalWidget(QWidget):
    """VirusTotal integration widget."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._api_key = ""
        self._enabled = True
        self._client: Optional[VirusTotalClient] = None
        self._current_file = ""
        self._worker: Optional[VTWorker] = None
        self._load_config()
        self._setup_ui()
    
    def _load_config(self):
        """Load API key and enabled state from config file."""
        config_dir = os.path.join(os.path.expanduser("~"), ".cage")
        
        # Load API key
        api_key_file = os.path.join(config_dir, "vt_api_key.txt")
        if os.path.exists(api_key_file):
            try:
                with open(api_key_file, 'r') as f:
                    self._api_key = f.read().strip()
                if self._api_key and HAS_VT:
                    self._client = VirusTotalClient(self._api_key)
            except:
                pass
        
        # Load enabled state
        enabled_file = os.path.join(config_dir, "vt_enabled.txt")
        if os.path.exists(enabled_file):
            try:
                with open(enabled_file, 'r') as f:
                    self._enabled = f.read().strip().lower() == "true"
            except:
                self._enabled = True
    
    def _save_api_key(self, key: str):
        """Save API key to config file."""
        config_dir = os.path.join(os.path.expanduser("~"), ".cage")
        os.makedirs(config_dir, exist_ok=True)
        config_file = os.path.join(config_dir, "vt_api_key.txt")
        
        try:
            with open(config_file, 'w') as f:
                f.write(key)
            self._api_key = key
            if key and HAS_VT:
                self._client = VirusTotalClient(key)
        except Exception as e:
            QMessageBox.warning(self, "Error", f"Could not save API key: {e}")
    
    def _save_enabled(self, enabled: bool):
        """Save enabled state to config file."""
        config_dir = os.path.join(os.path.expanduser("~"), ".cage")
        os.makedirs(config_dir, exist_ok=True)
        config_file = os.path.join(config_dir, "vt_enabled.txt")
        
        try:
            with open(config_file, 'w') as f:
                f.write("true" if enabled else "false")
            self._enabled = enabled
        except:
            pass
    
    def _toggle_enabled(self):
        """Toggle VT enabled state."""
        self._enabled = not self._enabled
        self._save_enabled(self._enabled)
        self._update_enabled_ui()
    
    def _update_enabled_ui(self):
        """Update UI based on enabled state."""
        if self._enabled:
            self.enable_btn.setText("✓ Enabled")
            self.enable_btn.setStyleSheet("""
                QPushButton {
                    background: #2d3a2d;
                    border: 1px solid #4ec9b0;
                    border-radius: 6px;
                    padding: 6px 12px;
                    color: #4ec9b0;
                }
                QPushButton:hover {
                    background: #36463a;
                }
            """)
            self.scan_btn.setEnabled(bool(self._api_key and self._current_file))
            self.api_btn.setEnabled(True)
        else:
            self.enable_btn.setText("✗ Disabled")
            self.enable_btn.setStyleSheet("""
                QPushButton {
                    background: #3a2d2d;
                    border: 1px solid #e94560;
                    border-radius: 6px;
                    padding: 6px 12px;
                    color: #e94560;
                }
                QPushButton:hover {
                    background: #46363a;
                }
            """)
            self.scan_btn.setEnabled(False)
            self.api_btn.setEnabled(False)
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)
        
        # Header
        header = QHBoxLayout()
        
        title = QLabel("🔍 VirusTotal Scanner")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        title.setStyleSheet("color: #e4e4e4;")
        header.addWidget(title)
        
        header.addStretch()
        
        # Enable/Disable toggle button
        self.enable_btn = QPushButton("✓ Enabled")
        self.enable_btn.setToolTip("Click to enable/disable VirusTotal integration")
        self.enable_btn.clicked.connect(self._toggle_enabled)
        header.addWidget(self.enable_btn)
        
        # API Key button
        self.api_btn = QPushButton("🔑 API Key")
        self.api_btn.setStyleSheet("""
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
        self.api_btn.clicked.connect(self._configure_api_key)
        header.addWidget(self.api_btn)
        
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
        
        # Risk gauge
        self.risk_gauge = RiskGauge()
        layout.addWidget(self.risk_gauge)
        
        # Status
        self.status_label = QLabel("")
        self.status_label.setStyleSheet("color: #9898a8; font-size: 11px;")
        layout.addWidget(self.status_label)
        
        # Results table
        results_group = QGroupBox("Detection Results")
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
        
        self.results_table = QTableWidget()
        self.results_table.setColumnCount(3)
        self.results_table.setHorizontalHeaderLabels(["Engine", "Detected", "Result"])
        self.results_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.results_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Fixed)
        self.results_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.results_table.setColumnWidth(1, 80)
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
        
        layout.addWidget(results_group)
        
        # Permalink
        self.permalink_label = QLabel("")
        self.permalink_label.setOpenExternalLinks(True)
        self.permalink_label.setStyleSheet("color: #569cd6; font-size: 11px;")
        layout.addWidget(self.permalink_label)
        
        # Check if API key is set
        self._update_api_status()
        self._update_enabled_ui()
    
    def _update_api_status(self):
        if self._api_key:
            self.api_btn.setText("🔑 API Key ✓")
            self.api_btn.setStyleSheet("""
                QPushButton {
                    background: #2d3a2d;
                    border: 1px solid #4ec9b0;
                    border-radius: 6px;
                    padding: 6px 12px;
                    color: #4ec9b0;
                }
                QPushButton:hover {
                    background: #36463a;
                }
            """)
        else:
            self.api_btn.setText("🔑 API Key")
            self.api_btn.setStyleSheet("""
                QPushButton {
                    background: #3a2d2d;
                    border: 1px solid #e94560;
                    border-radius: 6px;
                    padding: 6px 12px;
                    color: #e94560;
                }
                QPushButton:hover {
                    background: #46363a;
                }
            """)
    
    def _configure_api_key(self):
        dialog = APIKeyDialog(self._api_key, self)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            key = dialog.get_key()
            self._save_api_key(key)
            self._update_api_status()
    
    def set_file(self, file_path: str):
        """Set the current file for scanning."""
        self._current_file = file_path
        if file_path:
            basename = os.path.basename(file_path)
            self.file_label.setText(f"📁 {basename}")
            self.scan_btn.setEnabled(bool(self._api_key))
        else:
            self.file_label.setText("No file selected")
            self.scan_btn.setEnabled(False)
    
    def _scan_current_file(self):
        if not self._current_file:
            QMessageBox.warning(self, "No File", "Please select a file first.")
            return
        
        if not self._api_key:
            QMessageBox.warning(self, "No API Key", "Please configure your VirusTotal API key first.")
            return
        
        if not HAS_VT:
            QMessageBox.warning(self, "Module Missing", "VirusTotal module not available.")
            return
        
        if not self._client:
            self._client = VirusTotalClient(self._api_key)
        
        # Start background scan
        self.scan_btn.setEnabled(False)
        self.scan_btn.setText("⏳ Scanning...")
        self.status_label.setText("Querying VirusTotal...")
        
        self._worker = VTWorker(self._client, self._current_file)
        self._worker.finished.connect(self._on_scan_complete)
        self._worker.error.connect(self._on_scan_error)
        self._worker.start()
    
    def _on_scan_complete(self, result: Optional[VTResult]):
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("🔍 Scan File")
        
        if result is None:
            self.status_label.setText("⚠️ File not found in VirusTotal database")
            self.risk_gauge.reset()
            self.results_table.setRowCount(0)
            self.permalink_label.setText("")
            return
        
        # Update gauge
        self.risk_gauge.set_score(result.positives, result.total)
        
        # Update status
        if result.scan_date:
            self.status_label.setText(f"Last scanned: {result.scan_date.strftime('%Y-%m-%d %H:%M')}")
        else:
            self.status_label.setText("Scan complete")
        
        # Update table
        self.results_table.setRowCount(len(result.detections))
        for i, det in enumerate(result.detections):
            # Engine
            engine_item = QTableWidgetItem(det.engine)
            self.results_table.setItem(i, 0, engine_item)
            
            # Detected
            detected_item = QTableWidgetItem("✓ Yes" if det.detected else "✗ No")
            if det.detected:
                detected_item.setForeground(QColor("#e94560"))
            else:
                detected_item.setForeground(QColor("#4ec9b0"))
            self.results_table.setItem(i, 1, detected_item)
            
            # Result
            result_item = QTableWidgetItem(det.result or "-")
            if det.detected:
                result_item.setForeground(QColor("#ce9178"))
            self.results_table.setItem(i, 2, result_item)
        
        # Permalink
        if result.permalink:
            self.permalink_label.setText(
                f'<a href="{result.permalink}" style="color: #569cd6;">View full report on VirusTotal</a>'
            )
    
    def _on_scan_error(self, error: str):
        self.scan_btn.setEnabled(True)
        self.scan_btn.setText("🔍 Scan File")
        self.status_label.setText(f"❌ Error: {error}")
        QMessageBox.critical(self, "Scan Error", f"Failed to scan file:\n{error}")


