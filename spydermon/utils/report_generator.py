"""
Report Generator - Enhanced Reports for SpyderMon
Generates comprehensive PDF, JSON, HTML, and YARA reports with full analysis data
"""

import json
import os
from typing import Dict, List, Optional, Any
from datetime import datetime
from pathlib import Path
from dataclasses import dataclass, field, asdict
from loguru import logger

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter, A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import inch, cm
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, 
        PageBreak, ListFlowable, ListItem, KeepTogether
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
    HAS_REPORTLAB = True
except ImportError:
    HAS_REPORTLAB = False


@dataclass
class ReportMetadata:
    """Metadata for generated reports."""
    title: str = "SpyderMon Analysis Report"
    analyst: str = ""
    case_id: str = ""
    classification: str = "Internal"
    generated_at: str = field(default_factory=lambda: datetime.now().isoformat())
    tool_version: str = "1.0.0"


@dataclass 
class ExecutiveSummary:
    """Executive summary for reports."""
    risk_level: str = "Unknown"  # Low, Medium, High, Critical
    risk_score: int = 0
    key_findings: List[str] = field(default_factory=list)
    recommendations: List[str] = field(default_factory=list)
    iocs_count: int = 0


class ReportGenerator:
    """
    Enhanced report generator for SpyderMon.
    
    Supported formats:
    - JSON: Machine-readable analysis data with full details
    - PDF: Professional formatted report with executive summary
    - HTML: Web-viewable report with styling
    - YARA: Auto-generated YARA rules for detection
    - CSV: IOC export for SIEM integration
    - MISP: MISP-compatible threat intelligence format
    """
    
    def __init__(self, output_dir: str = None):
        self._output_dir = output_dir or os.path.expanduser("~/Documents/SpyderMon/reports")
        os.makedirs(self._output_dir, exist_ok=True)
        self._metadata = ReportMetadata()
    
    def set_metadata(self, **kwargs):
        """Set report metadata."""
        for key, value in kwargs.items():
            if hasattr(self._metadata, key):
                setattr(self._metadata, key, value)
    
    # ========================================================================
    # JSON Report Generation
    # ========================================================================
    
    def generate_json_report(
        self, 
        analysis_data: Dict, 
        filename: str = None,
        include_raw_data: bool = True
    ) -> str:
        """
        Generate comprehensive JSON report from analysis data.
        
        Args:
            analysis_data: Dictionary containing analysis results
            filename: Output filename (auto-generated if None)
            include_raw_data: Include raw bytes/strings data
            
        Returns:
            Path to generated report
        """
        if not filename:
            filename = f"spydermon_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        filepath = os.path.join(self._output_dir, filename)
        
        # Build comprehensive report structure
        report = {
            "report_metadata": asdict(self._metadata),
            "executive_summary": self._generate_executive_summary(analysis_data),
            "file_analysis": analysis_data.get('file_info', {}),
            "pe_analysis": analysis_data.get('pe', {}),
            "security_features": analysis_data.get('security', {}),
            "behavioral_indicators": analysis_data.get('behavior', {}),
            "network_activity": analysis_data.get('network', {}),
            "file_activity": analysis_data.get('files', {}),
            "memory_analysis": analysis_data.get('memory', {}),
            "timeline_events": analysis_data.get('timeline', []),
            "reverse_engineering": {
                "packer_detection": analysis_data.get('packers', {}),
                "anti_analysis": analysis_data.get('anti_analysis', {}),
                "suspicious_patterns": analysis_data.get('patterns', []),
            },
            "indicators_of_compromise": self._extract_iocs(analysis_data),
            "mitre_attack_mapping": analysis_data.get('mitre', []),
            "yara_matches": analysis_data.get('yara_matches', []),
            "warnings": analysis_data.get('warnings', []),
        }
        
        if include_raw_data:
            report["strings"] = analysis_data.get('strings', [])
            report["imports"] = analysis_data.get('imports', [])
            report["exports"] = analysis_data.get('exports', [])
        
        # Make serializable
        serializable = self._make_serializable(report)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(serializable, f, indent=2, ensure_ascii=False)
        
        logger.info(f"JSON report saved: {filepath}")
        return filepath
    
    # ========================================================================
    # PDF Report Generation (Enhanced)
    # ========================================================================
    
    def generate_pdf_report(
        self, 
        analysis_data: Dict, 
        filename: str = None,
        include_appendices: bool = True
    ) -> Optional[str]:
        """
        Generate professional PDF report with executive summary.
        
        Args:
            analysis_data: Dictionary containing analysis results
            filename: Output filename (auto-generated if None)
            include_appendices: Include detailed appendices
            
        Returns:
            Path to generated report or None if failed
        """
        if not HAS_REPORTLAB:
            logger.warning("reportlab not installed. Run: pip install reportlab")
            return None
        
        if not filename:
            filename = f"spydermon_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf"
        
        filepath = os.path.join(self._output_dir, filename)
        
        try:
            doc = SimpleDocTemplate(
                filepath, 
                pagesize=A4,
                rightMargin=50, 
                leftMargin=50,
                topMargin=60, 
                bottomMargin=50
            )
            
            story = []
            styles = self._get_custom_styles()
            
            # Cover Page
            self._add_cover_page(story, styles, analysis_data)
            story.append(PageBreak())
            
            # Table of Contents (placeholder)
            self._add_toc(story, styles)
            story.append(PageBreak())
            
            # Executive Summary
            self._add_executive_summary_section(story, styles, analysis_data)
            story.append(PageBreak())
            
            # File Information
            self._add_file_info_section(story, styles, analysis_data)
            
            # Security Analysis
            self._add_security_section(story, styles, analysis_data)
            
            # Behavioral Analysis
            self._add_behavioral_section(story, styles, analysis_data)
            
            # Network Activity
            self._add_network_section(story, styles, analysis_data)
            
            # Indicators of Compromise
            self._add_ioc_section(story, styles, analysis_data)
            
            # MITRE ATT&CK Mapping
            self._add_mitre_section(story, styles, analysis_data)
            
            # Warnings & Recommendations
            self._add_warnings_section(story, styles, analysis_data)
            
            if include_appendices:
                story.append(PageBreak())
                self._add_appendices(story, styles, analysis_data)
            
            # Build PDF
            doc.build(story)
            logger.info(f"PDF report saved: {filepath}")
            return filepath
            
        except Exception as e:
            logger.error(f"Error generating PDF: {e}")
            return None
    
    def _get_custom_styles(self):
        """Get custom paragraph styles for PDF."""
        styles = getSampleStyleSheet()
        
        styles.add(ParagraphStyle(
            'CoverTitle',
            parent=styles['Heading1'],
            fontSize=32,
            spaceAfter=30,
            textColor=colors.HexColor('#1a1a2e'),
            alignment=TA_CENTER
        ))
        
        styles.add(ParagraphStyle(
            'CoverSubtitle',
            parent=styles['Normal'],
            fontSize=14,
            textColor=colors.HexColor('#4a4a6a'),
            alignment=TA_CENTER,
            spaceAfter=10
        ))
        
        styles.add(ParagraphStyle(
            'SectionHeading',
            parent=styles['Heading2'],
            fontSize=16,
            spaceBefore=25,
            spaceAfter=12,
            textColor=colors.HexColor('#0984e3'),
            borderColor=colors.HexColor('#0984e3'),
            borderWidth=0,
            borderPadding=0,
        ))
        
        styles.add(ParagraphStyle(
            'SubsectionHeading',
            parent=styles['Heading3'],
            fontSize=12,
            spaceBefore=15,
            spaceAfter=8,
            textColor=colors.HexColor('#2d3436'),
        ))
        
        styles.add(ParagraphStyle(
            'RiskCritical',
            parent=styles['Normal'],
            fontSize=14,
            textColor=colors.HexColor('#e74c3c'),
            fontName='Helvetica-Bold'
        ))
        
        styles.add(ParagraphStyle(
            'RiskHigh',
            parent=styles['Normal'],
            fontSize=14,
            textColor=colors.HexColor('#e67e22'),
            fontName='Helvetica-Bold'
        ))
        
        styles.add(ParagraphStyle(
            'RiskMedium',
            parent=styles['Normal'],
            fontSize=14,
            textColor=colors.HexColor('#f1c40f'),
            fontName='Helvetica-Bold'
        ))
        
        styles.add(ParagraphStyle(
            'RiskLow',
            parent=styles['Normal'],
            fontSize=14,
            textColor=colors.HexColor('#27ae60'),
            fontName='Helvetica-Bold'
        ))
        
        styles.add(ParagraphStyle(
            'CodeBlock',
            parent=styles['Code'],
            fontSize=8,
            fontName='Courier',
            backColor=colors.HexColor('#f5f5f5'),
            leftIndent=10,
            borderColor=colors.HexColor('#ddd'),
            borderWidth=1,
            borderPadding=5
        ))
        
        return styles
    
    def _add_cover_page(self, story, styles, data):
        """Add cover page to PDF."""
        story.append(Spacer(1, 2*inch))
        
        story.append(Paragraph("🔍 SpyderMon", styles['CoverTitle']))
        story.append(Paragraph("Advanced Process Analysis Report", styles['CoverSubtitle']))
        
        story.append(Spacer(1, inch))
        
        file_info = data.get('file_info', {})
        file_name = file_info.get('name', 'Unknown File')
        story.append(Paragraph(f"<b>Target:</b> {file_name}", styles['CoverSubtitle']))
        
        story.append(Spacer(1, 0.5*inch))
        
        # Classification box
        classification = self._metadata.classification
        story.append(Paragraph(f"<b>Classification:</b> {classification}", styles['CoverSubtitle']))
        
        story.append(Spacer(1, 2*inch))
        
        # Metadata table
        meta_data = [
            ['Generated', datetime.now().strftime('%Y-%m-%d %H:%M:%S')],
            ['Analyst', self._metadata.analyst or 'N/A'],
            ['Case ID', self._metadata.case_id or 'N/A'],
            ['Tool Version', self._metadata.tool_version],
        ]
        
        meta_table = Table(meta_data, colWidths=[1.5*inch, 3*inch])
        meta_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('TEXTCOLOR', (0, 0), (-1, -1), colors.HexColor('#4a4a6a')),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        story.append(meta_table)
    
    def _add_toc(self, story, styles):
        """Add table of contents placeholder."""
        story.append(Paragraph("📋 Table of Contents", styles['SectionHeading']))
        story.append(Spacer(1, 0.3*inch))
        
        toc_items = [
            "1. Executive Summary",
            "2. File Information",
            "3. Security Analysis",
            "4. Behavioral Analysis",
            "5. Network Activity",
            "6. Indicators of Compromise",
            "7. MITRE ATT&CK Mapping",
            "8. Warnings & Recommendations",
            "A. Appendices",
        ]
        
        for item in toc_items:
            story.append(Paragraph(item, styles['Normal']))
            story.append(Spacer(1, 5))
    
    def _add_executive_summary_section(self, story, styles, data):
        """Add executive summary section."""
        story.append(Paragraph("1. Executive Summary", styles['SectionHeading']))
        
        summary = self._generate_executive_summary(data)
        
        # Risk Level box
        risk_level = summary.get('risk_level', 'Unknown')
        risk_style_map = {
            'Critical': 'RiskCritical',
            'High': 'RiskHigh', 
            'Medium': 'RiskMedium',
            'Low': 'RiskLow'
        }
        risk_style = risk_style_map.get(risk_level, 'Normal')
        
        story.append(Paragraph(f"<b>Overall Risk Level:</b> {risk_level} ({summary.get('risk_score', 0)}/100)", 
                              styles.get(risk_style, styles['Normal'])))
        story.append(Spacer(1, 0.2*inch))
        
        # Key Findings
        story.append(Paragraph("<b>Key Findings:</b>", styles['SubsectionHeading']))
        findings = summary.get('key_findings', ['No significant findings'])
        for finding in findings[:10]:
            story.append(Paragraph(f"• {finding}", styles['Normal']))
        
        story.append(Spacer(1, 0.2*inch))
        
        # Recommendations
        story.append(Paragraph("<b>Recommendations:</b>", styles['SubsectionHeading']))
        recommendations = summary.get('recommendations', ['Continue monitoring'])
        for rec in recommendations[:5]:
            story.append(Paragraph(f"• {rec}", styles['Normal']))
        
        story.append(Spacer(1, 0.2*inch))
        
        # Quick Stats
        story.append(Paragraph("<b>Quick Statistics:</b>", styles['SubsectionHeading']))
        stats_data = [
            ['Metric', 'Value'],
            ['IOCs Found', str(summary.get('iocs_count', 0))],
            ['Network Connections', str(data.get('network', {}).get('connections', 0))],
            ['Files Accessed', str(len(data.get('files', {}).get('accessed', [])))],
            ['Suspicious APIs', str(len(data.get('behavior', {}).get('suspicious_apis', [])))],
            ['YARA Matches', str(len(data.get('yara_matches', [])))],
        ]
        
        stats_table = Table(stats_data, colWidths=[2.5*inch, 2*inch])
        stats_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#74b9ff')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
        ]))
        story.append(stats_table)
    
    def _add_file_info_section(self, story, styles, data):
        """Add file information section."""
        story.append(Paragraph("2. File Information", styles['SectionHeading']))
        
        file_info = data.get('file_info', {})
        
        info_data = [
            ['Property', 'Value'],
            ['File Name', str(file_info.get('name', 'N/A'))],
            ['File Path', str(file_info.get('path', 'N/A'))[:60] + '...'],
            ['File Size', f"{file_info.get('size', 0):,} bytes"],
            ['File Type', str(file_info.get('type', 'N/A'))],
            ['Architecture', str(file_info.get('architecture', 'N/A'))],
            ['Compilation Date', str(file_info.get('timestamp', 'N/A'))],
            ['Entry Point', str(file_info.get('entry_point', 'N/A'))],
        ]
        
        table = self._create_styled_table(info_data, '#0984e3')
        story.append(table)
        
        story.append(Spacer(1, 0.2*inch))
        
        # Hashes
        story.append(Paragraph("<b>Cryptographic Hashes:</b>", styles['SubsectionHeading']))
        hash_data = [
            ['Algorithm', 'Hash Value'],
            ['MD5', str(file_info.get('md5', 'N/A'))],
            ['SHA1', str(file_info.get('sha1', 'N/A'))],
            ['SHA256', str(file_info.get('sha256', 'N/A'))],
            ['ImpHash', str(file_info.get('imphash', 'N/A'))],
            ['Rich Header', str(file_info.get('rich_hash', 'N/A'))],
        ]
        
        table = self._create_styled_table(hash_data, '#6c5ce7')
        story.append(table)
    
    def _add_security_section(self, story, styles, data):
        """Add security analysis section."""
        story.append(Paragraph("3. Security Analysis", styles['SectionHeading']))
        
        security = data.get('security', {})
        
        # Security Features
        story.append(Paragraph("<b>Security Features:</b>", styles['SubsectionHeading']))
        
        features = [
            ('ASLR (Address Space Layout Randomization)', security.get('aslr', False)),
            ('DEP/NX (Data Execution Prevention)', security.get('dep', False)),
            ('CFG (Control Flow Guard)', security.get('cfg', False)),
            ('SEH Protection', security.get('seh', False)),
            ('High Entropy VA', security.get('high_entropy_va', False)),
            ('Authenticode Signature', security.get('signed', False)),
        ]
        
        feature_data = [['Security Feature', 'Status']]
        for name, enabled in features:
            status = '✓ Enabled' if enabled else '✗ Disabled'
            feature_data.append([name, status])
        
        table = self._create_styled_table(feature_data, '#00b894')
        story.append(table)
        
        story.append(Spacer(1, 0.2*inch))
        
        # Packer Detection
        packer = data.get('packers', {})
        if packer:
            story.append(Paragraph("<b>Packer Detection:</b>", styles['SubsectionHeading']))
            packer_name = packer.get('name', 'Unknown')
            packer_conf = packer.get('confidence', 0)
            story.append(Paragraph(f"Detected: {packer_name} (Confidence: {packer_conf}%)", styles['Normal']))
    
    def _add_behavioral_section(self, story, styles, data):
        """Add behavioral analysis section."""
        story.append(Paragraph("4. Behavioral Analysis", styles['SectionHeading']))
        
        behavior = data.get('behavior', {})
        
        # Suspicious APIs
        suspicious_apis = behavior.get('suspicious_apis', [])
        if suspicious_apis:
            story.append(Paragraph("<b>Suspicious API Calls:</b>", styles['SubsectionHeading']))
            for api in suspicious_apis[:15]:
                story.append(Paragraph(f"• {api}", styles['Normal']))
        
        story.append(Spacer(1, 0.2*inch))
        
        # Process Activity
        story.append(Paragraph("<b>Process Activity Summary:</b>", styles['SubsectionHeading']))
        activity_data = [
            ['Metric', 'Value'],
            ['Peak CPU Usage', f"{behavior.get('peak_cpu', 0):.1f}%"],
            ['Peak Memory', f"{behavior.get('peak_memory', 0):.0f} MB"],
            ['Threads Created', str(behavior.get('threads', 0))],
            ['Child Processes', str(behavior.get('child_processes', 0))],
        ]
        
        table = self._create_styled_table(activity_data, '#e17055')
        story.append(table)
    
    def _add_network_section(self, story, styles, data):
        """Add network activity section."""
        story.append(Paragraph("5. Network Activity", styles['SectionHeading']))
        
        network = data.get('network', {})
        connections = network.get('connections_list', [])
        
        story.append(Paragraph(f"<b>Total Connections:</b> {network.get('connections', 0)}", styles['Normal']))
        story.append(Paragraph(f"<b>Unique Hosts:</b> {network.get('hosts', 0)}", styles['Normal']))
        story.append(Spacer(1, 0.2*inch))
        
        if connections:
            story.append(Paragraph("<b>Connection Details:</b>", styles['SubsectionHeading']))
            conn_data = [['Remote IP', 'Port', 'Protocol', 'Status']]
            for conn in connections[:20]:
                conn_data.append([
                    conn.get('remote_ip', 'N/A'),
                    str(conn.get('port', 'N/A')),
                    conn.get('protocol', 'TCP'),
                    conn.get('status', 'N/A')
                ])
            
            table = self._create_styled_table(conn_data, '#00cec9')
            story.append(table)
    
    def _add_ioc_section(self, story, styles, data):
        """Add IOC section."""
        story.append(Paragraph("6. Indicators of Compromise", styles['SectionHeading']))
        
        iocs = self._extract_iocs(data)
        
        for ioc_type, ioc_list in iocs.items():
            if ioc_list:
                story.append(Paragraph(f"<b>{ioc_type.upper()}:</b>", styles['SubsectionHeading']))
                for ioc in ioc_list[:10]:
                    story.append(Paragraph(f"• {ioc}", styles['Normal']))
                story.append(Spacer(1, 0.1*inch))
    
    def _add_mitre_section(self, story, styles, data):
        """Add MITRE ATT&CK mapping section."""
        story.append(Paragraph("7. MITRE ATT&CK Mapping", styles['SectionHeading']))
        
        mitre = data.get('mitre', [])
        
        if mitre:
            mitre_data = [['Technique ID', 'Name', 'Tactic']]
            for technique in mitre[:15]:
                mitre_data.append([
                    technique.get('id', 'N/A'),
                    technique.get('name', 'N/A'),
                    technique.get('tactic', 'N/A')
                ])
            
            table = self._create_styled_table(mitre_data, '#a29bfe')
            story.append(table)
        else:
            story.append(Paragraph("No MITRE ATT&CK techniques identified.", styles['Normal']))
    
    def _add_warnings_section(self, story, styles, data):
        """Add warnings and recommendations section."""
        story.append(Paragraph("8. Warnings & Recommendations", styles['SectionHeading']))
        
        warnings = data.get('warnings', [])
        
        if warnings:
            story.append(Paragraph("<b>Warnings:</b>", styles['SubsectionHeading']))
            for warning in warnings[:15]:
                story.append(Paragraph(f"⚠️ {warning}", styles['Normal']))
        else:
            story.append(Paragraph("✓ No significant warnings.", styles['Normal']))
    
    def _add_appendices(self, story, styles, data):
        """Add appendices with detailed data."""
        story.append(Paragraph("Appendix A: Detailed Data", styles['SectionHeading']))
        
        # Strings sample
        strings = data.get('strings', [])
        if strings:
            story.append(Paragraph("<b>Sample Strings (First 30):</b>", styles['SubsectionHeading']))
            for s in strings[:30]:
                if len(str(s)) < 100:
                    story.append(Paragraph(f"• {s}", styles['Normal']))
        
        # Imports sample
        imports = data.get('imports', [])
        if imports:
            story.append(Paragraph("<b>Imported Functions (First 30):</b>", styles['SubsectionHeading']))
            for imp in imports[:30]:
                story.append(Paragraph(f"• {imp}", styles['Normal']))
    
    def _create_styled_table(self, data, header_color):
        """Create a styled table."""
        table = Table(data, colWidths=None)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor(header_color)),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 6),
            ('TOPPADDING', (0, 0), (-1, -1), 6),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.grey),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.white, colors.HexColor('#f8f9fa')]),
        ]))
        return table
    
    # ========================================================================
    # HTML Report Generation
    # ========================================================================
    
    def generate_html_report(self, analysis_data: Dict, filename: str = None) -> str:
        """Generate HTML report for web viewing."""
        if not filename:
            filename = f"spydermon_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
        
        filepath = os.path.join(self._output_dir, filename)
        
        summary = self._generate_executive_summary(analysis_data)
        file_info = analysis_data.get('file_info', {})
        security = analysis_data.get('security', {})
        iocs = self._extract_iocs(analysis_data)
        
        html_content = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>SpyderMon Analysis Report</title>
    <style>
        :root {{
            --primary: #0984e3;
            --danger: #e74c3c;
            --warning: #f39c12;
            --success: #27ae60;
            --dark: #2d3436;
            --light: #f5f6fa;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{ 
            font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
            background: var(--light);
            color: var(--dark);
            line-height: 1.6;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}
        header {{
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%);
            color: white;
            padding: 40px 20px;
            text-align: center;
        }}
        header h1 {{ font-size: 2.5em; margin-bottom: 10px; }}
        header .subtitle {{ opacity: 0.8; }}
        .card {{
            background: white;
            border-radius: 10px;
            box-shadow: 0 2px 10px rgba(0,0,0,0.1);
            margin: 20px 0;
            padding: 25px;
        }}
        .card h2 {{
            color: var(--primary);
            border-bottom: 2px solid var(--primary);
            padding-bottom: 10px;
            margin-bottom: 20px;
        }}
        .risk-badge {{
            display: inline-block;
            padding: 8px 20px;
            border-radius: 20px;
            color: white;
            font-weight: bold;
        }}
        .risk-critical {{ background: var(--danger); }}
        .risk-high {{ background: #e67e22; }}
        .risk-medium {{ background: var(--warning); }}
        .risk-low {{ background: var(--success); }}
        table {{ width: 100%; border-collapse: collapse; margin: 15px 0; }}
        th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background: var(--primary); color: white; }}
        tr:hover {{ background: #f5f5f5; }}
        .ioc-list {{ list-style: none; }}
        .ioc-list li {{ 
            padding: 8px 12px;
            margin: 5px 0;
            background: #f8f9fa;
            border-left: 3px solid var(--primary);
            font-family: monospace;
        }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
        }}
        .stat-card {{
            background: linear-gradient(135deg, var(--primary) 0%, #74b9ff 100%);
            color: white;
            padding: 20px;
            border-radius: 10px;
            text-align: center;
        }}
        .stat-card .value {{ font-size: 2em; font-weight: bold; }}
        .stat-card .label {{ opacity: 0.9; }}
        footer {{ text-align: center; padding: 20px; color: #666; }}
        .warning {{ color: var(--danger); }}
        .success {{ color: var(--success); }}
    </style>
</head>
<body>
    <header>
        <h1>🔍 SpyderMon</h1>
        <p class="subtitle">Advanced Process Analysis Report</p>
        <p style="margin-top: 20px;">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </header>
    
    <div class="container">
        <div class="card">
            <h2>📊 Executive Summary</h2>
            <p><strong>Target:</strong> {file_info.get('name', 'Unknown')}</p>
            <p style="margin: 15px 0;">
                <strong>Risk Level:</strong> 
                <span class="risk-badge risk-{summary.get('risk_level', 'medium').lower()}">{summary.get('risk_level', 'Unknown')} ({summary.get('risk_score', 0)}/100)</span>
            </p>
            
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="value">{summary.get('iocs_count', 0)}</div>
                    <div class="label">IOCs Found</div>
                </div>
                <div class="stat-card">
                    <div class="value">{analysis_data.get('network', {}).get('connections', 0)}</div>
                    <div class="label">Network Connections</div>
                </div>
                <div class="stat-card">
                    <div class="value">{len(analysis_data.get('warnings', []))}</div>
                    <div class="label">Warnings</div>
                </div>
                <div class="stat-card">
                    <div class="value">{len(analysis_data.get('yara_matches', []))}</div>
                    <div class="label">YARA Matches</div>
                </div>
            </div>
        </div>
        
        <div class="card">
            <h2>📁 File Information</h2>
            <table>
                <tr><th>Property</th><th>Value</th></tr>
                <tr><td>File Name</td><td>{file_info.get('name', 'N/A')}</td></tr>
                <tr><td>File Size</td><td>{file_info.get('size', 0):,} bytes</td></tr>
                <tr><td>File Type</td><td>{file_info.get('type', 'N/A')}</td></tr>
                <tr><td>Architecture</td><td>{file_info.get('architecture', 'N/A')}</td></tr>
                <tr><td>MD5</td><td style="font-family: monospace;">{file_info.get('md5', 'N/A')}</td></tr>
                <tr><td>SHA256</td><td style="font-family: monospace; font-size: 0.9em;">{file_info.get('sha256', 'N/A')}</td></tr>
            </table>
        </div>
        
        <div class="card">
            <h2>🛡️ Security Features</h2>
            <table>
                <tr><th>Feature</th><th>Status</th></tr>
                <tr><td>ASLR</td><td class="{'success' if security.get('aslr') else 'warning'}">{'✓ Enabled' if security.get('aslr') else '✗ Disabled'}</td></tr>
                <tr><td>DEP/NX</td><td class="{'success' if security.get('dep') else 'warning'}">{'✓ Enabled' if security.get('dep') else '✗ Disabled'}</td></tr>
                <tr><td>CFG</td><td class="{'success' if security.get('cfg') else 'warning'}">{'✓ Enabled' if security.get('cfg') else '✗ Disabled'}</td></tr>
                <tr><td>Authenticode</td><td class="{'success' if security.get('signed') else 'warning'}">{'✓ Signed' if security.get('signed') else '✗ Not Signed'}</td></tr>
            </table>
        </div>
        
        <div class="card">
            <h2>🎯 Indicators of Compromise</h2>
            {''.join(f"<h3>{ioc_type.upper()}</h3><ul class='ioc-list'>{''.join(f'<li>{ioc}</li>' for ioc in ioc_list[:10])}</ul>" for ioc_type, ioc_list in iocs.items() if ioc_list)}
        </div>
        
        <div class="card">
            <h2>⚠️ Warnings</h2>
            {'<ul>' + ''.join(f'<li class="warning">{w}</li>' for w in analysis_data.get('warnings', [])[:15]) + '</ul>' if analysis_data.get('warnings') else '<p class="success">✓ No significant warnings.</p>'}
        </div>
    </div>
    
    <footer>
        <p>Generated by SpyderMon - Advanced Process Monitor & Analyzer</p>
        <p>Report Version: {self._metadata.tool_version}</p>
    </footer>
</body>
</html>'''
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(html_content)
        
        logger.info(f"HTML report saved: {filepath}")
        return filepath
    
    # ========================================================================
    # CSV IOC Export
    # ========================================================================
    
    def generate_ioc_csv(self, analysis_data: Dict, filename: str = None) -> str:
        """Generate CSV file with IOCs for SIEM integration."""
        if not filename:
            filename = f"spydermon_iocs_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
        
        filepath = os.path.join(self._output_dir, filename)
        
        iocs = self._extract_iocs(analysis_data)
        file_info = analysis_data.get('file_info', {})
        
        lines = ['type,value,context,source_file,timestamp']
        
        for ioc_type, ioc_list in iocs.items():
            for ioc in ioc_list:
                lines.append(f'{ioc_type},"{ioc}","Extracted from analysis","{file_info.get("name", "unknown")}","{datetime.now().isoformat()}"')
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write('\n'.join(lines))
        
        logger.info(f"IOC CSV saved: {filepath}")
        return filepath
    
    # ========================================================================
    # YARA Rule Generation (Enhanced)
    # ========================================================================
    
    def generate_yara_rule(
        self, 
        analysis_data: Dict, 
        filename: str = None,
        rule_name: str = None
    ) -> str:
        """Generate enhanced YARA rule from analysis data."""
        if not filename:
            filename = f"spydermon_rule_{datetime.now().strftime('%Y%m%d_%H%M%S')}.yar"
        
        filepath = os.path.join(self._output_dir, filename)
        
        file_info = analysis_data.get('file_info', {})
        pe_info = analysis_data.get('pe', {})
        strings = analysis_data.get('strings', [])
        imports = analysis_data.get('imports', [])
        
        if not rule_name:
            rule_name = self._sanitize_rule_name(file_info.get('name', 'unknown'))
        
        # Build comprehensive YARA rule
        rule_lines = [
            f'/*',
            f' * SpyderMon Auto-Generated YARA Rule',
            f' * Generated: {datetime.now().strftime("%Y-%m-%d %H:%M:%S")}',
            f' * Target: {file_info.get("name", "unknown")}',
            f' */',
            f'',
            f'rule SpyderMon_{rule_name}',
            f'{{',
            f'    meta:',
            f'        description = "Auto-generated rule by SpyderMon Advanced Process Analyzer"',
            f'        author = "SpyderMon"',
            f'        date = "{datetime.now().strftime("%Y-%m-%d")}"',
            f'        hash_md5 = "{file_info.get("md5", "")}"',
            f'        hash_sha256 = "{file_info.get("sha256", "")}"',
            f'        imphash = "{pe_info.get("imphash", "")}"',
            f'        file_type = "{file_info.get("type", "")}"',
            f'        architecture = "{file_info.get("architecture", "")}"',
            f'',
            f'    strings:',
        ]
        
        # Add unique strings
        string_count = 0
        added_strings = set()
        for i, s in enumerate(strings[:30]):
            s_str = str(s) if not isinstance(s, str) else s
            if len(s_str) >= 6 and s_str.isprintable() and s_str not in added_strings:
                safe_string = s_str.replace('"', '\\"').replace('\\', '\\\\')
                rule_lines.append(f'        $str{string_count} = "{safe_string}" ascii wide')
                added_strings.add(s_str)
                string_count += 1
        
        # Add suspicious imports as comments
        suspicious_imports = [i for i in imports if any(x in str(i).lower() for x in 
            ['virtualalloc', 'writeprocess', 'createremote', 'loadlibrary', 'getprocaddress'])]
        
        if suspicious_imports:
            rule_lines.append('')
            rule_lines.append('        // Suspicious imports detected:')
            for imp in suspicious_imports[:10]:
                rule_lines.append(f'        // - {imp}')
        
        rule_lines.extend([
            '',
            '    condition:',
            f'        uint16(0) == 0x5A4D and',  # MZ header
            f'        filesize < 50MB and',
            f'        {max(1, string_count // 4)} of ($str*)',
            '}',
        ])
        
        rule_content = '\n'.join(rule_lines)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            f.write(rule_content)
        
        logger.info(f"YARA rule saved: {filepath}")
        return filepath
    
    # ========================================================================
    # Helper Methods
    # ========================================================================
    
    def _generate_executive_summary(self, data: Dict) -> Dict:
        """Generate executive summary from analysis data."""
        warnings = data.get('warnings', [])
        security = data.get('security', {})
        behavior = data.get('behavior', {})
        iocs = self._extract_iocs(data)
        
        # Calculate risk score
        risk_score = 0
        
        # Missing security features
        if not security.get('aslr'): risk_score += 10
        if not security.get('dep'): risk_score += 10
        if not security.get('cfg'): risk_score += 5
        if not security.get('signed'): risk_score += 15
        
        # Packed binary
        if security.get('packed'): risk_score += 20
        
        # Warnings
        risk_score += min(30, len(warnings) * 3)
        
        # IOCs
        ioc_count = sum(len(v) for v in iocs.values())
        risk_score += min(20, ioc_count * 2)
        
        # Suspicious APIs
        suspicious_apis = behavior.get('suspicious_apis', [])
        risk_score += min(15, len(suspicious_apis) * 5)
        
        risk_score = min(100, risk_score)
        
        # Determine risk level
        if risk_score >= 70:
            risk_level = 'Critical'
        elif risk_score >= 50:
            risk_level = 'High'
        elif risk_score >= 30:
            risk_level = 'Medium'
        else:
            risk_level = 'Low'
        
        # Generate key findings
        key_findings = []
        if security.get('packed'):
            key_findings.append("Binary appears to be packed or encrypted")
        if not security.get('signed'):
            key_findings.append("Binary is not digitally signed")
        if suspicious_apis:
            key_findings.append(f"{len(suspicious_apis)} suspicious API calls detected")
        if ioc_count > 0:
            key_findings.append(f"{ioc_count} indicators of compromise extracted")
        if len(warnings) > 0:
            key_findings.append(f"{len(warnings)} security warnings identified")
        
        if not key_findings:
            key_findings.append("No significant malicious indicators found")
        
        # Generate recommendations
        recommendations = []
        if risk_level in ['Critical', 'High']:
            recommendations.append("Isolate the file and prevent execution")
            recommendations.append("Submit to sandbox for behavioral analysis")
            recommendations.append("Check IOCs against threat intelligence")
        elif risk_level == 'Medium':
            recommendations.append("Perform additional behavioral analysis")
            recommendations.append("Monitor file activity if executed")
        else:
            recommendations.append("Continue monitoring as needed")
        
        return {
            'risk_level': risk_level,
            'risk_score': risk_score,
            'key_findings': key_findings,
            'recommendations': recommendations,
            'iocs_count': ioc_count,
        }
    
    def _extract_iocs(self, data: Dict) -> Dict[str, List[str]]:
        """Extract IOCs from analysis data."""
        iocs = {
            'ip_addresses': [],
            'domains': [],
            'urls': [],
            'emails': [],
            'file_hashes': [],
            'registry_keys': [],
            'mutexes': [],
        }
        
        file_info = data.get('file_info', {})
        
        # Add file hashes
        if file_info.get('md5'):
            iocs['file_hashes'].append(f"MD5: {file_info['md5']}")
        if file_info.get('sha256'):
            iocs['file_hashes'].append(f"SHA256: {file_info['sha256']}")
        
        # Extract from strings
        import re
        strings = data.get('strings', [])
        for s in strings:
            s_str = str(s)
            
            # IPs
            ip_match = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', s_str)
            iocs['ip_addresses'].extend(ip_match)
            
            # URLs
            url_match = re.findall(r'https?://[^\s<>"]+', s_str)
            iocs['urls'].extend(url_match)
            
            # Emails
            email_match = re.findall(r'\b[\w.-]+@[\w.-]+\.\w+\b', s_str)
            iocs['emails'].extend(email_match)
        
        # Deduplicate
        for key in iocs:
            iocs[key] = list(set(iocs[key]))[:50]  # Max 50 per type
        
        return iocs
    
    def _make_serializable(self, obj: Any) -> Any:
        """Make object JSON serializable."""
        if isinstance(obj, dict):
            return {k: self._make_serializable(v) for k, v in obj.items()}
        elif isinstance(obj, list):
            return [self._make_serializable(v) for v in obj]
        elif isinstance(obj, datetime):
            return obj.isoformat()
        elif hasattr(obj, '__dict__'):
            return self._make_serializable(obj.__dict__)
        else:
            try:
                json.dumps(obj)
                return obj
            except:
                return str(obj)
    
    def _sanitize_rule_name(self, name: str) -> str:
        """Sanitize name for YARA rule."""
        import re
        name = os.path.splitext(name)[0]
        name = re.sub(r'[^a-zA-Z0-9_]', '_', name)
        return name[:50] or 'Unknown'


