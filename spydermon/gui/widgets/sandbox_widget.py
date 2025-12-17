"""
Sandbox Widget - UI for Windows Sandbox integration
Run files in isolated Windows Sandbox environment
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QGroupBox, QMessageBox, QCheckBox,
    QSpinBox, QFormLayout
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

import os
from typing import Optional

# Import Sandbox
try:
    from spydermon.utils.sandbox import WindowsSandbox, SandboxConfig
    HAS_SANDBOX = True
except ImportError:
    HAS_SANDBOX = False


class SandboxWidget(QWidget):
    """Windows Sandbox integration widget."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._sandbox: Optional[WindowsSandbox] = None
        self._current_file = ""
        self._init_sandbox()
        self._setup_ui()
    
    def _init_sandbox(self):
        """Initialize sandbox integration."""
        if HAS_SANDBOX:
            self._sandbox = WindowsSandbox()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)
        
        # Header
        header = QHBoxLayout()
        
        title = QLabel("🛡️ Windows Sandbox")
        title_font = QFont()
        title_font.setPointSize(14)
        title_font.setBold(True)
        title.setFont(title_font)
        title.setStyleSheet("color: #e4e4e4;")
        header.addWidget(title)
        
        # Status indicator
        if self._sandbox and self._sandbox.is_available:
            status = QLabel("✓ Sandbox Available")
            status.setStyleSheet("color: #4ec9b0; font-size: 11px;")
        else:
            status = QLabel("⚠ Sandbox Not Available")
            status.setStyleSheet("color: #e94560; font-size: 11px;")
        header.addWidget(status)
        
        header.addStretch()
        
        # Launch button
        self.launch_btn = QPushButton("🚀 Launch Sandbox")
        self.launch_btn.setStyleSheet("""
            QPushButton {
                background: #569cd6;
                border: none;
                border-radius: 6px;
                padding: 8px 20px;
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
        self.launch_btn.clicked.connect(self._launch_sandbox)
        self.launch_btn.setEnabled(False)
        header.addWidget(self.launch_btn)
        
        layout.addLayout(header)
        
        # File info
        self.file_label = QLabel("No file selected")
        self.file_label.setStyleSheet("color: #707080; font-size: 11px;")
        layout.addWidget(self.file_label)
        
        # Info box
        info_box = QFrame()
        info_box.setStyleSheet("""
            QFrame {
                background: #1a1a2e;
                border: 1px solid #3a3a5a;
                border-radius: 8px;
            }
        """)
        info_layout = QVBoxLayout(info_box)
        info_layout.setContentsMargins(16, 16, 16, 16)
        
        info_title = QLabel("🔒 About Windows Sandbox")
        info_title.setStyleSheet("color: #569cd6; font-size: 13px; font-weight: bold;")
        info_layout.addWidget(info_title)
        
        info_text = QLabel(
            "Windows Sandbox provides a lightweight, isolated desktop environment "
            "for safely running untrusted applications. When you close the sandbox, "
            "all changes are discarded.\n\n"
            "• The analyzed file is mounted read-only by default\n"
            "• Network access is disabled for safety\n"
            "• No changes affect your host system"
        )
        info_text.setWordWrap(True)
        info_text.setStyleSheet("color: #9898a8; font-size: 11px; line-height: 1.4;")
        info_layout.addWidget(info_text)
        
        layout.addWidget(info_box)
        
        # Options
        options_group = QGroupBox("Sandbox Options")
        options_group.setStyleSheet("""
            QGroupBox {
                color: #9898a8;
                border: 1px solid #3a3a4a;
                border-radius: 8px;
                margin-top: 12px;
                padding: 16px;
                padding-top: 24px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                subcontrol-position: top left;
                left: 12px;
                top: 4px;
            }
        """)
        options_layout = QFormLayout(options_group)
        options_layout.setContentsMargins(8, 8, 8, 8)
        options_layout.setSpacing(10)
        options_layout.setLabelAlignment(Qt.AlignmentFlag.AlignRight)
        options_layout.setFormAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        
        # Auto-execute checkbox
        self.auto_exec_check = QCheckBox("Auto-execute file when sandbox starts")
        self.auto_exec_check.setStyleSheet("color: #e4e4e4;")
        self.auto_exec_check.setToolTip("⚠ Only enable for files you trust won't damage the sandbox")
        options_layout.addRow(self.auto_exec_check)
        
        # Networking checkbox
        self.networking_check = QCheckBox("Enable network access")
        self.networking_check.setStyleSheet("color: #e4e4e4;")
        self.networking_check.setToolTip("⚠ Malware may exfiltrate data or download payloads if enabled")
        options_layout.addRow(self.networking_check)
        
        # Read-only checkbox
        self.readonly_check = QCheckBox("Mount folder as read-only")
        self.readonly_check.setChecked(True)
        self.readonly_check.setStyleSheet("color: #e4e4e4;")
        self.readonly_check.setToolTip("Recommended: prevents malware from modifying host files")
        options_layout.addRow(self.readonly_check)
        
        # Memory
        memory_layout = QHBoxLayout()
        memory_layout.setContentsMargins(0, 0, 0, 0)
        self.memory_spin = QSpinBox()
        self.memory_spin.setRange(1024, 16384)
        self.memory_spin.setValue(4096)
        self.memory_spin.setSingleStep(1024)
        self.memory_spin.setSuffix(" MB")
        self.memory_spin.setFixedWidth(120)
        self.memory_spin.setStyleSheet("""
            QSpinBox {
                background: #252535;
                border: 1px solid #3a3a4a;
                border-radius: 4px;
                padding: 6px 8px;
                color: #e4e4e4;
                min-height: 24px;
            }
            QSpinBox::up-button, QSpinBox::down-button {
                width: 20px;
                background: #3a3a4a;
                border: none;
            }
            QSpinBox::up-button:hover, QSpinBox::down-button:hover {
                background: #4a4a5a;
            }
        """)
        memory_layout.addWidget(self.memory_spin)
        memory_layout.addStretch()
        
        memory_label = QLabel("Sandbox memory:")
        memory_label.setStyleSheet("color: #9898a8; font-size: 11px;")
        options_layout.addRow(memory_label, memory_layout)
        
        layout.addWidget(options_group)
        
        # Status/Requirements
        if not (self._sandbox and self._sandbox.is_available):
            req_box = QFrame()
            req_box.setStyleSheet("""
                QFrame {
                    background: #3a2d2d;
                    border: 1px solid #e94560;
                    border-radius: 8px;
                }
            """)
            req_layout = QVBoxLayout(req_box)
            req_layout.setContentsMargins(16, 16, 16, 16)
            
            req_title = QLabel("⚠ Windows Sandbox Not Available")
            req_title.setStyleSheet("color: #e94560; font-size: 13px; font-weight: bold;")
            req_layout.addWidget(req_title)
            
            req_text = QLabel(
                "Requirements:\n"
                "• Windows 10/11 Pro, Enterprise, or Education\n"
                "• Virtualization enabled in BIOS\n"
                "• Enable via: Settings → Apps → Optional Features → Windows Sandbox"
            )
            req_text.setStyleSheet("color: #ce9178; font-size: 11px;")
            req_layout.addWidget(req_text)
            
            layout.addWidget(req_box)
        
        layout.addStretch()
    
    def set_file(self, file_path: str):
        """Set the current file for sandbox execution."""
        self._current_file = file_path
        if file_path:
            basename = os.path.basename(file_path)
            self.file_label.setText(f"📁 {basename}")
            self.launch_btn.setEnabled(self._sandbox is not None and self._sandbox.is_available)
        else:
            self.file_label.setText("No file selected")
            self.launch_btn.setEnabled(False)
    
    def _launch_sandbox(self):
        """Launch Windows Sandbox with current file."""
        if not self._current_file:
            QMessageBox.warning(self, "No File", "Please select a file first.")
            return
        
        if not self._sandbox or not self._sandbox.is_available:
            QMessageBox.warning(self, "Not Available", self._sandbox.get_status_message() if self._sandbox else "Sandbox not initialized")
            return
        
        # Confirm if auto-execute is enabled
        if self.auto_exec_check.isChecked():
            reply = QMessageBox.question(
                self,
                "Confirm Auto-Execute",
                "Auto-execute is enabled. The file will run automatically when the sandbox starts.\n\n"
                "Are you sure you want to continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        
        # Confirm if networking is enabled
        if self.networking_check.isChecked():
            reply = QMessageBox.question(
                self,
                "Confirm Network Access",
                "⚠ Network access is enabled!\n\n"
                "Malware may:\n"
                "• Download additional payloads\n"
                "• Exfiltrate data\n"
                "• Connect to C2 servers\n\n"
                "Are you sure you want to continue?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply != QMessageBox.StandardButton.Yes:
                return
        
        # Launch sandbox
        success = self._sandbox.run_file(
            self._current_file,
            networking=self.networking_check.isChecked(),
            auto_execute=self.auto_exec_check.isChecked(),
            read_only=self.readonly_check.isChecked()
        )
        
        if success:
            QMessageBox.information(
                self,
                "Sandbox Launched",
                f"Windows Sandbox has been launched with:\n{os.path.basename(self._current_file)}\n\n"
                "The file is available at C:\\Sample\\ inside the sandbox."
            )
        else:
            QMessageBox.critical(self, "Launch Failed", "Failed to launch Windows Sandbox.")


