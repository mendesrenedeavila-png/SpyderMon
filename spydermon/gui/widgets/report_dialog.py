"""
Report Dialog - Professional report template selection and export
Provides HTML, PDF, JSON, and YARA report generation with customizable templates
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QGroupBox, QRadioButton, QButtonGroup,
    QLineEdit, QFileDialog, QMessageBox, QTextEdit,
    QTabWidget, QCheckBox, QComboBox
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont

import os
from datetime import datetime
from typing import Dict, Any, Optional


class ReportDialog(QDialog):
    """Dialog for selecting and configuring report templates."""
    
    def __init__(self, analysis_data: Dict[str, Any], parent=None):
        super().__init__(parent)
        self.analysis_data = analysis_data
        self.setWindowTitle("Generate Report")
        self.setMinimumSize(600, 500)
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setSpacing(16)
        
        # Header
        header = QLabel("📝 Generate Analysis Report")
        header.setStyleSheet("color: #569cd6; font-size: 16px; font-weight: bold;")
        layout.addWidget(header)
        
        # File info
        file_info = self.analysis_data.get("file_info", {})
        if file_info:
            info_text = f"File: {file_info.get('name', 'Unknown')}"
            info_label = QLabel(info_text)
            info_label.setStyleSheet("color: #9898a8; font-size: 11px;")
            layout.addWidget(info_label)
        
        # Format selection
        format_group = QGroupBox("Report Format")
        format_group.setStyleSheet("""
            QGroupBox {
                color: #9898a8;
                border: 1px solid #3a3a4a;
                border-radius: 8px;
                margin-top: 8px;
                padding: 16px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
            }
        """)
        format_layout = QVBoxLayout(format_group)
        
        self.format_buttons = QButtonGroup(self)
        
        formats = [
            ("html", "📄 HTML Report", "Professional HTML report with styling"),
            ("pdf", "📕 PDF Report", "Printable document format"),
            ("json", "🔧 JSON Export", "Machine-readable data format"),
            ("yara", "🎯 YARA Rule", "Detection rule from file indicators")
        ]
        
        for i, (fmt, label, desc) in enumerate(formats):
            radio = QRadioButton(label)
            radio.setStyleSheet("color: #e4e4e4; font-size: 12px;")
            radio.setProperty("format", fmt)
            if i == 0:
                radio.setChecked(True)
            
            desc_label = QLabel(desc)
            desc_label.setStyleSheet("color: #707080; font-size: 10px; margin-left: 20px;")
            
            format_layout.addWidget(radio)
            format_layout.addWidget(desc_label)
            self.format_buttons.addButton(radio)
        
        layout.addWidget(format_group)
        
        # Template selection
        template_group = QGroupBox("Template Style")
        template_group.setStyleSheet("""
            QGroupBox {
                color: #9898a8;
                border: 1px solid #3a3a4a;
                border-radius: 8px;
                margin-top: 8px;
                padding: 16px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
            }
        """)
        template_layout = QVBoxLayout(template_group)
        
        template_row = QHBoxLayout()
        template_label = QLabel("Style:")
        template_label.setStyleSheet("color: #9898a8;")
        template_row.addWidget(template_label)
        
        self.template_combo = QComboBox()
        self.template_combo.addItems(["Professional Dark", "Professional Light", "Minimal", "Technical"])
        self.template_combo.setStyleSheet("""
            QComboBox {
                background: #252535;
                border: 1px solid #3a3a4a;
                border-radius: 4px;
                padding: 6px;
                color: #e4e4e4;
            }
            QComboBox::drop-down {
                border: none;
            }
        """)
        template_row.addWidget(self.template_combo)
        template_row.addStretch()
        template_layout.addLayout(template_row)
        
        # Include sections
        sections_label = QLabel("Include sections:")
        sections_label.setStyleSheet("color: #9898a8;")
        template_layout.addWidget(sections_label)
        
        sections_row = QHBoxLayout()
        self.include_summary = QCheckBox("Summary")
        self.include_summary.setChecked(True)
        self.include_summary.setStyleSheet("color: #e4e4e4;")
        sections_row.addWidget(self.include_summary)
        
        self.include_hashes = QCheckBox("Hashes")
        self.include_hashes.setChecked(True)
        self.include_hashes.setStyleSheet("color: #e4e4e4;")
        sections_row.addWidget(self.include_hashes)
        
        self.include_security = QCheckBox("Security")
        self.include_security.setChecked(True)
        self.include_security.setStyleSheet("color: #e4e4e4;")
        sections_row.addWidget(self.include_security)
        
        self.include_warnings = QCheckBox("Warnings")
        self.include_warnings.setChecked(True)
        self.include_warnings.setStyleSheet("color: #e4e4e4;")
        sections_row.addWidget(self.include_warnings)
        
        sections_row.addStretch()
        template_layout.addLayout(sections_row)
        
        layout.addWidget(template_group)
        
        # Output path
        output_group = QGroupBox("Output")
        output_group.setStyleSheet("""
            QGroupBox {
                color: #9898a8;
                border: 1px solid #3a3a4a;
                border-radius: 8px;
                margin-top: 8px;
                padding: 16px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 12px;
            }
        """)
        output_layout = QHBoxLayout(output_group)
        
        self.output_path = QLineEdit()
        self.output_path.setPlaceholderText("Select output location...")
        self.output_path.setStyleSheet("""
            QLineEdit {
                background: #252535;
                border: 1px solid #3a3a4a;
                border-radius: 4px;
                padding: 6px;
                color: #e4e4e4;
            }
        """)
        # Set default path
        default_dir = os.path.join(os.path.expanduser("~"), "Documents", "Cage", "reports")
        os.makedirs(default_dir, exist_ok=True)
        file_name = file_info.get('name', 'analysis') if file_info else 'analysis'
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        self.output_path.setText(os.path.join(default_dir, f"{file_name}_{timestamp}.html"))
        output_layout.addWidget(self.output_path, 1)
        
        browse_btn = QPushButton("Browse...")
        browse_btn.setStyleSheet("""
            QPushButton {
                background: #2d2d3a;
                border: 1px solid #3a3a4a;
                border-radius: 4px;
                padding: 6px 12px;
                color: #9898a8;
            }
            QPushButton:hover {
                background: #36364a;
            }
        """)
        browse_btn.clicked.connect(self._browse_output)
        output_layout.addWidget(browse_btn)
        
        layout.addWidget(output_group)
        
        layout.addStretch()
        
        # Buttons
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        
        cancel_btn = QPushButton("Cancel")
        cancel_btn.setStyleSheet("""
            QPushButton {
                background: #2d2d3a;
                border: 1px solid #3a3a4a;
                border-radius: 6px;
                padding: 8px 20px;
                color: #9898a8;
            }
            QPushButton:hover {
                background: #36364a;
            }
        """)
        cancel_btn.clicked.connect(self.reject)
        btn_layout.addWidget(cancel_btn)
        
        generate_btn = QPushButton("Generate Report")
        generate_btn.setStyleSheet("""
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
        """)
        generate_btn.clicked.connect(self._generate_report)
        btn_layout.addWidget(generate_btn)
        
        layout.addLayout(btn_layout)
        
        # Update extension when format changes
        for btn in self.format_buttons.buttons():
            btn.toggled.connect(self._update_extension)
    
    def _browse_output(self):
        """Browse for output location."""
        selected_btn = self.format_buttons.checkedButton()
        fmt = selected_btn.property("format") if selected_btn else "html"
        
        extensions = {
            "html": "HTML Files (*.html)",
            "pdf": "PDF Files (*.pdf)",
            "json": "JSON Files (*.json)",
            "yara": "YARA Rules (*.yar)"
        }
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, "Save Report", self.output_path.text(),
            extensions.get(fmt, "All Files (*.*)")
        )
        if file_path:
            self.output_path.setText(file_path)
    
    def _update_extension(self):
        """Update file extension based on selected format."""
        selected_btn = self.format_buttons.checkedButton()
        if not selected_btn:
            return
        
        fmt = selected_btn.property("format")
        extensions = {"html": ".html", "pdf": ".pdf", "json": ".json", "yara": ".yar"}
        
        current_path = self.output_path.text()
        if current_path:
            base = os.path.splitext(current_path)[0]
            self.output_path.setText(base + extensions.get(fmt, ".txt"))
    
    def _generate_report(self):
        """Generate the report."""
        selected_btn = self.format_buttons.checkedButton()
        if not selected_btn:
            QMessageBox.warning(self, "Error", "Please select a format")
            return
        
        fmt = selected_btn.property("format")
        output_path = self.output_path.text()
        
        if not output_path:
            QMessageBox.warning(self, "Error", "Please select an output location")
            return
        
        try:
            # Ensure directory exists
            os.makedirs(os.path.dirname(output_path), exist_ok=True)
            
            if fmt == "html":
                self._generate_html(output_path)
            elif fmt == "pdf":
                self._generate_pdf(output_path)
            elif fmt == "json":
                self._generate_json(output_path)
            elif fmt == "yara":
                self._generate_yara(output_path)
            
            QMessageBox.information(
                self, "Success",
                f"Report generated successfully!\n\n{output_path}"
            )
            self.accept()
            
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Failed to generate report:\n{e}")
    
    def _generate_html(self, output_path: str):
        """Generate HTML report."""
        template = self.template_combo.currentText()
        
        # Get colors based on template
        if "Dark" in template:
            bg_color = "#1e1e2e"
            text_color = "#e4e4e4"
            accent_color = "#569cd6"
            secondary_bg = "#252535"
        elif "Light" in template:
            bg_color = "#ffffff"
            text_color = "#333333"
            accent_color = "#0066cc"
            secondary_bg = "#f5f5f5"
        elif "Minimal" in template:
            bg_color = "#ffffff"
            text_color = "#000000"
            accent_color = "#333333"
            secondary_bg = "#eeeeee"
        else:  # Technical
            bg_color = "#0a0a0a"
            text_color = "#00ff00"
            accent_color = "#00ff00"
            secondary_bg = "#1a1a1a"
        
        file_info = self.analysis_data.get("file_info", {})
        security = self.analysis_data.get("security", {})
        warnings = self.analysis_data.get("warnings", [])
        
        html = f'''<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>Cage Analysis Report - {file_info.get("name", "Unknown")}</title>
    <style>
        body {{
            font-family: 'Segoe UI', system-ui, sans-serif;
            background: {bg_color};
            color: {text_color};
            margin: 0;
            padding: 40px;
            line-height: 1.6;
        }}
        .container {{
            max-width: 900px;
            margin: 0 auto;
        }}
        h1 {{
            color: {accent_color};
            border-bottom: 2px solid {accent_color};
            padding-bottom: 10px;
        }}
        h2 {{
            color: {accent_color};
            margin-top: 30px;
        }}
        .section {{
            background: {secondary_bg};
            padding: 20px;
            border-radius: 8px;
            margin: 20px 0;
        }}
        .label {{
            color: #808080;
            font-size: 12px;
            text-transform: uppercase;
        }}
        .value {{
            font-family: 'Consolas', monospace;
            color: {text_color};
        }}
        .warning {{
            background: #3a2d2d;
            border-left: 4px solid #e94560;
            padding: 10px 15px;
            margin: 5px 0;
        }}
        .secure {{
            color: #4ec9b0;
        }}
        .insecure {{
            color: #e94560;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
        }}
        td {{
            padding: 8px;
            border-bottom: 1px solid #3a3a4a;
        }}
        .footer {{
            text-align: center;
            color: #808080;
            margin-top: 40px;
            font-size: 12px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <h1>🔒 Cage Analysis Report</h1>
        <p class="label">Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}</p>
'''
        
        if self.include_summary.isChecked() and file_info:
            html += f'''
        <h2>📁 File Summary</h2>
        <div class="section">
            <table>
                <tr><td class="label">Name</td><td class="value">{file_info.get("name", "N/A")}</td></tr>
                <tr><td class="label">Path</td><td class="value">{file_info.get("path", "N/A")}</td></tr>
                <tr><td class="label">Size</td><td class="value">{file_info.get("size", 0):,} bytes</td></tr>
                <tr><td class="label">Type</td><td class="value">{file_info.get("type", "N/A")}</td></tr>
                <tr><td class="label">Architecture</td><td class="value">{file_info.get("architecture", "N/A")}</td></tr>
            </table>
        </div>
'''
        
        if self.include_hashes.isChecked() and file_info:
            html += f'''
        <h2>🔐 Hashes</h2>
        <div class="section">
            <table>
                <tr><td class="label">MD5</td><td class="value">{file_info.get("md5", "N/A")}</td></tr>
                <tr><td class="label">SHA256</td><td class="value">{file_info.get("sha256", "N/A")}</td></tr>
                <tr><td class="label">ImpHash</td><td class="value">{file_info.get("imphash", "N/A")}</td></tr>
            </table>
        </div>
'''
        
        if self.include_security.isChecked() and security:
            html += '''
        <h2>🛡️ Security Features</h2>
        <div class="section">
            <table>
'''
            for feature, enabled in security.items():
                status_class = "secure" if enabled else "insecure"
                status_text = "✓ Enabled" if enabled else "✗ Disabled"
                html += f'                <tr><td class="label">{feature.upper()}</td><td class="{status_class}">{status_text}</td></tr>\n'
            html += '''
            </table>
        </div>
'''
        
        if self.include_warnings.isChecked() and warnings:
            html += '''
        <h2>⚠️ Warnings</h2>
        <div class="section">
'''
            for warning in warnings:
                html += f'            <div class="warning">{warning}</div>\n'
            html += '''
        </div>
'''
        
        html += f'''
        <div class="footer">
            <p>Generated by Cage - Process Monitor & Analyzer</p>
        </div>
    </div>
</body>
</html>
'''
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)
    
    def _generate_pdf(self, output_path: str):
        """Generate PDF report using existing report generator."""
        try:
            from spydermon.utils.report_generator import ReportGenerator
            gen = ReportGenerator()
            gen.generate_pdf_report(self.analysis_data, output_path)
        except ImportError:
            raise Exception("PDF generation requires reportlab. Install with: pip install reportlab")
    
    def _generate_json(self, output_path: str):
        """Generate JSON report."""
        import json
        
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(self.analysis_data, f, indent=2, default=str)
    
    def _generate_yara(self, output_path: str):
        """Generate YARA rule."""
        try:
            from spydermon.utils.report_generator import ReportGenerator
            gen = ReportGenerator()
            gen.generate_yara_rule(self.analysis_data, output_path)
        except ImportError:
            raise Exception("Report generator not available")


