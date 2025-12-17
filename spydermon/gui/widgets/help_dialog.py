"""
Help Dialog - Comprehensive help system for SpyderMon
"""

from PyQt6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QTabWidget, 
    QTextBrowser, QPushButton, QLabel, QFrame
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont


class HelpDialog(QDialog):
    """Comprehensive help dialog for SpyderMon application."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("SpyderMon Help")
        self.setMinimumSize(700, 550)
        self.resize(800, 600)
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        
        # Header
        header = QFrame()
        header.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #1a1a2e, stop:1 #16213e);
                padding: 16px;
            }
        """)
        header_layout = QVBoxLayout(header)
        
        title = QLabel("🔍 SpyderMon Help Center")
        title.setStyleSheet("color: #569cd6; font-size: 24px; font-weight: 700;")
        header_layout.addWidget(title)
        
        subtitle = QLabel("Advanced Process Monitor & Analyzer")
        subtitle.setStyleSheet("color: #808080; font-size: 12px;")
        header_layout.addWidget(subtitle)
        
        layout.addWidget(header)
        
        # Tabs
        tabs = QTabWidget()
        tabs.setStyleSheet("""
            QTabWidget::pane {
                border: none;
                background-color: #1e1e2e;
            }
            QTabBar::tab {
                background-color: #252526;
                color: #808080;
                padding: 8px 16px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background-color: #1e1e2e;
                color: #d4d4d4;
                border-bottom: 2px solid #569cd6;
            }
        """)
        
        # Quick Start tab
        tabs.addTab(self._create_quickstart_page(), "🚀 Quick Start")
        
        # Features tab
        tabs.addTab(self._create_features_page(), "✨ Features")
        
        # Use Cases tab
        tabs.addTab(self._create_use_cases_page(), "🎯 Use Cases")
        
        # PE Analysis tab
        tabs.addTab(self._create_pe_page(), "🔍 PE Analysis")
        
        # Reverse Engineering tab
        tabs.addTab(self._create_reverse_engineering_page(), "🔧 Reverse Engineering")
        
        # Window Monitor tab
        tabs.addTab(self._create_window_monitor_page(), "🪟 Window Monitor")
        
        # Keyboard Shortcuts tab
        tabs.addTab(self._create_shortcuts_page(), "⌨️ Shortcuts")
        
        # VirusTotal tab
        tabs.addTab(self._create_virustotal_page(), "🔍 VirusTotal")
        
        # Troubleshooting tab
        tabs.addTab(self._create_troubleshooting_page(), "🔧 Troubleshooting")
        
        layout.addWidget(tabs)
        
        # Close button
        btn_layout = QHBoxLayout()
        btn_layout.addStretch()
        
        close_btn = QPushButton("Close")
        close_btn.setFixedSize(100, 32)
        close_btn.setStyleSheet("""
            QPushButton {
                background-color: #264f78;
                color: white;
                border: none;
                border-radius: 4px;
                font-weight: 600;
            }
            QPushButton:hover {
                background-color: #2d5a88;
            }
        """)
        close_btn.clicked.connect(self.close)
        btn_layout.addWidget(close_btn)
        btn_layout.setContentsMargins(16, 8, 16, 16)
        
        layout.addLayout(btn_layout)
    
    def _create_browser(self, html: str) -> QTextBrowser:
        """Create a styled text browser."""
        browser = QTextBrowser()
        browser.setOpenExternalLinks(True)
        browser.setStyleSheet("""
            QTextBrowser {
                background-color: #1e1e2e;
                color: #d4d4d4;
                border: none;
                padding: 16px;
                font-size: 13px;
            }
        """)
        browser.setHtml(html)
        return browser
    
    def _create_quickstart_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">Getting Started with Cage</h2>
        
        <h3 style="color: #4ec9b0;">1. Select an Executable</h3>
        <p>Click <b>"Browse..."</b> or drag and drop an .exe, .dll, or .sys file into the file selector.</p>
        
        <h3 style="color: #4ec9b0;">2. Configure Resource Limits (Optional)</h3>
        <p>Set CPU and memory limits in the Resource panel to control the process.</p>
        
        <h3 style="color: #4ec9b0;">3. Start Monitoring</h3>
        <p>Click the <b>"▶ Start"</b> button to launch and monitor the process.</p>
        
        <h3 style="color: #4ec9b0;">4. Explore the Tabs</h3>
        <ul>
            <li><b>🏠 Overview</b> - Dashboard with consolidated statistics</li>
            <li><b>📋 Logs</b> - Real-time stdout/stderr output</li>
            <li><b>📊 Metrics</b> - CPU, memory, and I/O graphs</li>
            <li><b>🌐 Network</b> - Active connections and remote hosts</li>
            <li><b>📂 Files</b> - Files opened by the process</li>
            <li><b>🧠 Memory</b> - Strings extracted from process memory</li>
            <li><b>🔍 PE Analysis</b> - Complete executable analysis</li>
        </ul>
        
        <h3 style="color: #4ec9b0;">5. Generate Reports</h3>
        <p>Use <b>File → Export</b> to generate JSON, PDF, or YARA reports.</p>
        """
        return self._create_browser(html)
    
    def _create_features_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">Features Overview</h2>
        
        <h3 style="color: #ce9178;">📊 Real-time Monitoring</h3>
        <ul>
            <li><b>CPU Usage</b> - Track processor utilization</li>
            <li><b>Memory</b> - Monitor RAM consumption</li>
            <li><b>Threads</b> - Active thread count</li>
            <li><b>I/O Operations</b> - Disk read/write tracking</li>
            <li><b>Network</b> - Connection monitoring with service detection</li>
        </ul>
        
        <h3 style="color: #ce9178;">🔍 PE Analysis</h3>
        <ul>
            <li><b>Hashes</b> - MD5, SHA1, SHA256, ImpHash, Rich Header</li>
            <li><b>Security</b> - ASLR, DEP, CFG, SEH detection</li>
            <li><b>Imports/Exports</b> - Function analysis with suspicious API detection</li>
            <li><b>Sections</b> - Entropy analysis for packing detection</li>
            <li><b>Resources</b> - Icons, manifests, embedded resources</li>
            <li><b>TLS Callbacks</b> - Pre-execution code detection</li>
        </ul>
        
        <h3 style="color: #ce9178;">🛡️ Threat Detection</h3>
        <ul>
            <li>Suspicious API categories (injection, persistence, evasion)</li>
            <li>Child process tracking</li>
            <li>Registry monitoring for persistence</li>
            <li>System diff analysis (before/after)</li>
        </ul>
        
        <h3 style="color: #ce9178;">📝 Report Generation</h3>
        <ul>
            <li><b>JSON</b> - Machine-readable analysis data</li>
            <li><b>PDF</b> - Professional report format</li>
            <li><b>YARA</b> - Auto-generated detection rules</li>
        </ul>
        """
        return self._create_browser(html)
    
    def _create_use_cases_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">Use Cases & Scenarios</h2>
        
        <p>Cage supports a wide range of security and analysis scenarios. Here are the most common use cases:</p>
        
        <h3 style="color: #ce9178;">🦠 Malware Analysis</h3>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Use Case</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">How to Do It</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>Quick Triage</b></td>
                <td style="padding: 8px;">Load file → PE Analysis → Check hashes, security features, imports → Use YARA Scanner</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #4ec9b0;"><b>Behavioral Analysis</b></td>
                <td style="padding: 8px;">Start process → Monitor Network, Files, Memory tabs → Timeline for events</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>Unpacking Malware</b></td>
                <td style="padding: 8px;">Check Packer Detection → Run process → Memory Scan for unpacked strings</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #4ec9b0;"><b>Config Extraction</b></td>
                <td style="padding: 8px;">Load sample → Auto-detect malware family → Extract C2, keys, IOCs</td>
            </tr>
        </table>
        
        <h3 style="color: #ce9178;">🔍 Threat Hunting</h3>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Use Case</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">How to Do It</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>Anti-Analysis Detection</b></td>
                <td style="padding: 8px;">Reverse Engineering → Anti-Analysis tab → View techniques with MITRE mapping</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #4ec9b0;"><b>Network IOC Hunt</b></td>
                <td style="padding: 8px;">Run process → Network tab → Hosts tree → Look for suspicious IPs</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>Memory Forensics</b></td>
                <td style="padding: 8px;">Memory tab → Scan → Filter by URLs/IPs/Paths → Export IOCs</td>
            </tr>
        </table>
        
        <h3 style="color: #ce9178;">🚨 Incident Response</h3>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Use Case</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">How to Do It</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>Rapid Assessment</b></td>
                <td style="padding: 8px;">Load file → PE Analysis only (no execution) → Get hashes → Check threat intel</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #4ec9b0;"><b>Evidence Collection</b></td>
                <td style="padding: 8px;">Full analysis → File → Export PDF report with hashes and findings</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>Live Monitoring</b></td>
                <td style="padding: 8px;">Monitor running process → Timeline → Capture screenshots</td>
            </tr>
        </table>
        
        <h3 style="color: #ce9178;">🔧 Reverse Engineering</h3>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Use Case</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">How to Do It</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>Static Analysis</b></td>
                <td style="padding: 8px;">PE Analysis → Sections (entropy) → Imports/Exports → Strings</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #4ec9b0;"><b>Disassembly</b></td>
                <td style="padding: 8px;">Disassembler → Go to address → Search → Functions list</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;"><b>API Hashing</b></td>
                <td style="padding: 8px;">Dynamic Imports Analyzer → Supports ROR13, DJB2, CRC32</td>
            </tr>
        </table>
        
        <h3 style="color: #ce9178;">🛡️ Additional Scenarios</h3>
        <ul>
            <li><b>Security Testing:</b> Verify ASLR/DEP/CFG, find hardcoded secrets, check bundled libraries</li>
            <li><b>Digital Forensics:</b> Hash documentation, attribution analysis, timeline reconstruction</li>
            <li><b>Quality Assurance:</b> Resource leak detection, network behavior verification</li>
            <li><b>Education:</b> Training new analysts, CTF challenges, security research</li>
        </ul>
        
        <p style="color: #808080; margin-top: 16px;">📖 For detailed step-by-step guides, see <code>docs/USE_CASES.md</code></p>
        """
        return self._create_browser(html)
    
    def _create_pe_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">PE Analysis Guide</h2>
        
        <h3 style="color: #4ec9b0;">What is PE Analysis?</h3>
        <p>PE (Portable Executable) analysis examines Windows executables to understand their 
        structure, behavior, and potential threats without executing them.</p>
        
        <h3 style="color: #4ec9b0;">Security Features</h3>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Feature</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Description</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;">ASLR</td>
                <td style="padding: 8px;">Randomizes memory addresses to prevent exploits</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #4ec9b0;">DEP/NX</td>
                <td style="padding: 8px;">Prevents code execution in data areas</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;">CFG</td>
                <td style="padding: 8px;">Control Flow Guard prevents ROP attacks</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #4ec9b0;">Authenticode</td>
                <td style="padding: 8px;">Digital signature for code authenticity</td>
            </tr>
        </table>
        
        <h3 style="color: #4ec9b0;">Suspicious API Categories</h3>
        <ul>
            <li><b style="color: #ce9178;">Process Injection:</b> VirtualAllocEx, WriteProcessMemory, CreateRemoteThread</li>
            <li><b style="color: #ce9178;">Persistence:</b> RegSetValueEx, CreateService, SetWindowsHookEx</li>
            <li><b style="color: #ce9178;">Evasion:</b> IsDebuggerPresent, VirtualProtect, GetTickCount</li>
            <li><b style="color: #ce9178;">Keylogging:</b> GetAsyncKeyState, GetKeyboardState</li>
        </ul>
        
        <h3 style="color: #4ec9b0;">Understanding Entropy</h3>
        <p>High entropy (>7.0) in sections often indicates encrypted or packed code, 
        which may be used to hide malicious content.</p>
        """
        return self._create_browser(html)
    
    def _create_shortcuts_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">Keyboard Shortcuts</h2>
        
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 10px; text-align: left; color: #9cdcfe;">Shortcut</th>
                <th style="padding: 10px; text-align: left; color: #9cdcfe;">Action</th>
            </tr>
            <tr>
                <td style="padding: 10px; color: #4ec9b0; font-family: monospace;">Ctrl+O</td>
                <td style="padding: 10px;">Open executable file</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 10px; color: #4ec9b0; font-family: monospace;">Ctrl+Q</td>
                <td style="padding: 10px;">Exit application</td>
            </tr>
            <tr>
                <td style="padding: 10px; color: #4ec9b0; font-family: monospace;">F1</td>
                <td style="padding: 10px;">Open Help</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 10px; color: #4ec9b0; font-family: monospace;">F5</td>
                <td style="padding: 10px;">Start process</td>
            </tr>
            <tr>
                <td style="padding: 10px; color: #4ec9b0; font-family: monospace;">F6</td>
                <td style="padding: 10px;">Stop process</td>
            </tr>
        </table>
        
        <h3 style="color: #569cd6; margin-top: 20px;">Dashboard Navigation</h3>
        <p>Click on any stat card in the Overview tab to navigate directly to that feature's detailed view.</p>
        """
        return self._create_browser(html)
    
    def _create_virustotal_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">VirusTotal Integration</h2>
        
        <p>Check file reputation using VirusTotal's database of 70+ antivirus engines.</p>
        
        <h3 style="color: #4ec9b0;">🔑 Getting Started</h3>
        <ol>
            <li><b>Get an API Key:</b> Sign up at <a href="https://www.virustotal.com" style="color: #569cd6;">virustotal.com</a> (free tier available)</li>
            <li><b>Configure Key:</b> Click "API Key" button and enter your key</li>
            <li><b>Enable/Disable:</b> Use the toggle button to enable or disable VirusTotal</li>
            <li><b>Scan:</b> Select a file and click "Scan File"</li>
        </ol>
        
        <h3 style="color: #4ec9b0;">🎯 Risk Score</h3>
        <p>The risk gauge shows detection rates:</p>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Score</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Status</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Meaning</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;">0-20%</td>
                <td style="padding: 8px;">Clean</td>
                <td style="padding: 8px;">File is likely safe</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #dcdcaa;">20-50%</td>
                <td style="padding: 8px;">Suspicious</td>
                <td style="padding: 8px;">Some engines flagged it</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #ce9178;">50-80%</td>
                <td style="padding: 8px;">Likely Malicious</td>
                <td style="padding: 8px;">Many engines detected threats</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #e94560;">80-100%</td>
                <td style="padding: 8px;">Malicious</td>
                <td style="padding: 8px;">Almost all engines flagged it</td>
            </tr>
        </table>
        
        <h3 style="color: #4ec9b0;">🔒 Privacy Notes</h3>
        <ul>
            <li>Only file <b>hashes</b> are sent to VirusTotal, not the file itself</li>
            <li>Your API key is stored locally in <code>~/.cage/vt_api_key.txt</code></li>
            <li>Disable VirusTotal if you don't want any network requests</li>
        </ul>
        
        <h3 style="color: #4ec9b0;">⚙️ Settings Persistence</h3>
        <ul>
            <li>API key is saved between sessions</li>
            <li>Enable/Disable state is preserved</li>
            <li>Results are cached to avoid duplicate queries</li>
        </ul>
        
        <h3 style="color: #4ec9b0;">⚠️ Rate Limits</h3>
        <p>Free API accounts have limits (4 requests/minute). Premium accounts have higher limits.</p>
        """
        return self._create_browser(html)
    
    def _create_troubleshooting_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">Troubleshooting</h2>
        
        <h3 style="color: #e94560;">No Logs Appearing?</h3>
        <ul>
            <li>Console applications (cmd.exe, python) show output in Logs tab</li>
            <li>GUI applications (notepad.exe) typically don't produce console output</li>
            <li>Check the Metrics tab for process activity</li>
        </ul>
        
        <h3 style="color: #e94560;">PE Analysis Not Working?</h3>
        <ul>
            <li>Make sure <code>pefile</code> is installed: <code>pip install pefile</code></li>
            <li>Verify the file is a valid Windows PE file (.exe, .dll, .sys)</li>
        </ul>
        
        <h3 style="color: #e94560;">Disassembler Not Working?</h3>
        <ul>
            <li>Install Capstone: <code>pip install capstone</code></li>
            <li>Select correct architecture (x86 or x64)</li>
        </ul>
        
        <h3 style="color: #e94560;">PDF Export Failing?</h3>
        <ul>
            <li>Install reportlab: <code>pip install reportlab</code></li>
        </ul>
        
        <h3 style="color: #e94560;">Screenshots Not Working?</h3>
        <ul>
            <li>Install Pillow: <code>pip install Pillow</code></li>
        </ul>
        
        <h3 style="color: #e94560;">Memory Scan Takes Too Long?</h3>
        <ul>
            <li>Large processes with many memory regions take longer to scan</li>
            <li>The scan is limited to 500 strings by default</li>
            <li>Protected processes may have limited accessible memory</li>
        </ul>
        
        <h3 style="color: #e94560;">Network Connections Not Showing?</h3>
        <ul>
            <li>The process must have active network connections</li>
            <li>Check if the process is opening sockets</li>
            <li>Some connections may close quickly</li>
        </ul>
        
        <h3 style="color: #569cd6; margin-top: 20px;">Getting Help</h3>
        <p>For additional support, please visit the project repository or open an issue.</p>
        <p>User manual available at: <code>docs/USER_MANUAL_PT.md</code></p>
        """
        return self._create_browser(html)
    
    def _create_reverse_engineering_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">Reverse Engineering Tools</h2>
        
        <p>Cage includes powerful reverse engineering features for malware analysis.</p>
        
        <h3 style="color: #4ec9b0;">🔒 Packer Detection</h3>
        <p>Identifies packed or protected executables.</p>
        <ul>
            <li><b>Supported Packers:</b> UPX, ASPack, Themida, VMProtect, MPRESS, PECompact, and more</li>
            <li><b>Entropy Analysis:</b> High entropy (>7.0) indicates compression/encryption</li>
            <li><b>Section Analysis:</b> Suspicious section names reveal packer signatures</li>
        </ul>
        
        <h4 style="color: #ce9178;">Interpreting Results:</h4>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Confidence</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Meaning</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #4ec9b0;">80-100%</td>
                <td style="padding: 8px;">Packer identified with high certainty</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #dcdcaa;">50-80%</td>
                <td style="padding: 8px;">Probably packed, verify manually</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #808080;">0-50%</td>
                <td style="padding: 8px;">Uncertain, may be false positive</td>
            </tr>
        </table>
        
        <h3 style="color: #4ec9b0;">🔧 Disassembler</h3>
        <p>View x86/x64 assembly code with syntax highlighting.</p>
        <ul>
            <li><b>Navigation:</b> Enter address in "Go to" field</li>
            <li><b>Search:</b> Find instructions by mnemonic or bytes</li>
            <li><b>Functions:</b> Auto-detected function boundaries</li>
            <li><b>Suspicious Patterns:</b> PUSHAD, RDTSC, INT 3 highlighted</li>
        </ul>
        
        <h4 style="color: #ce9178;">Instruction Colors:</h4>
        <ul>
            <li><span style="color: #4ec9b0;">■</span> <b>Cyan:</b> CALL instructions</li>
            <li><span style="color: #c586c0;">■</span> <b>Purple:</b> Jump instructions</li>
            <li><span style="color: #f14c4c;">■</span> <b>Red:</b> RET instructions</li>
            <li><span style="color: #ff8000;">■</span> <b>Orange:</b> Suspicious instructions</li>
        </ul>
        
        <h3 style="color: #4ec9b0;">🛡️ Anti-Debug/Anti-VM Detection</h3>
        <p>Detects evasion techniques used by malware.</p>
        
        <h4 style="color: #ce9178;">Categories:</h4>
        <ul>
            <li><b>Anti-Debug:</b> IsDebuggerPresent, timing checks, PEB flags</li>
            <li><b>Anti-VM:</b> VMware/VirtualBox detection, CPUID checks</li>
            <li><b>Anti-Sandbox:</b> Cuckoo/Sandboxie detection</li>
        </ul>
        
        <h4 style="color: #ce9178;">Risk Score:</h4>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Score</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Level</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Action</th>
            </tr>
            <tr>
                <td style="padding: 8px; color: #69db7c;">0-30</td>
                <td style="padding: 8px;">Low</td>
                <td style="padding: 8px;">Standard analysis approach</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px; color: #ffa000;">31-60</td>
                <td style="padding: 8px;">Medium</td>
                <td style="padding: 8px;">Consider anti-anti-debug tools</td>
            </tr>
            <tr>
                <td style="padding: 8px; color: #ff6b6b;">61-100</td>
                <td style="padding: 8px;">High</td>
                <td style="padding: 8px;">Use ScyllaHide or physical machine</td>
            </tr>
        </table>
        
        <h4 style="color: #ce9178;">MITRE ATT&CK Mapping:</h4>
        <ul>
            <li><b>T1622:</b> Debugger Evasion</li>
            <li><b>T1497.001:</b> System Checks</li>
            <li><b>T1497.003:</b> Time Based Evasion</li>
        </ul>
        """
        return self._create_browser(html)
    
    def _create_window_monitor_page(self) -> QTextBrowser:
        html = """
        <h2 style="color: #569cd6;">Window Monitor for Automation</h2>
        
        <p>Track all windows and controls created by a process for UI automation.</p>
        
        <h3 style="color: #4ec9b0;">🪟 Features</h3>
        <ul>
            <li><b>Window Hierarchy:</b> See all windows and popups</li>
            <li><b>Control Detection:</b> Buttons, text fields, lists, etc.</li>
            <li><b>Real-time Events:</b> Window opened/closed/focused</li>
            <li><b>Automation Export:</b> JSON with coordinates for scripts</li>
        </ul>
        
        <h3 style="color: #4ec9b0;">📊 Window Types</h3>
        <table style="border-collapse: collapse; width: 100%;">
            <tr style="background: #252526;">
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Icon</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Type</th>
                <th style="padding: 8px; text-align: left; color: #9cdcfe;">Description</th>
            </tr>
            <tr>
                <td style="padding: 8px;">🪟</td>
                <td style="padding: 8px; color: #4ec9b0;">MainWindow</td>
                <td style="padding: 8px;">Primary application window</td>
            </tr>
            <tr style="background: #252526;">
                <td style="padding: 8px;">📦</td>
                <td style="padding: 8px; color: #dcdcaa;">Dialog</td>
                <td style="padding: 8px;">Modal dialog box</td>
            </tr>
            <tr>
                <td style="padding: 8px;">💬</td>
                <td style="padding: 8px; color: #c586c0;">Popup</td>
                <td style="padding: 8px;">Menu or popup window</td>
            </tr>
        </table>
        
        <h3 style="color: #4ec9b0;">🎛️ Control Types Detected</h3>
        <ul>
            <li><b>Button:</b> Push buttons, checkboxes, radio buttons</li>
            <li><b>Edit:</b> Text input fields</li>
            <li><b>ComboBox:</b> Dropdown lists</li>
            <li><b>ListView:</b> Lists and data grids</li>
            <li><b>TreeView:</b> Hierarchical trees</li>
            <li><b>Static:</b> Labels and images</li>
        </ul>
        
        <h3 style="color: #4ec9b0;">📤 Exporting Data</h3>
        
        <h4 style="color: #ce9178;">Export Log (Full JSON)</h4>
        <p>Complete window data with all properties and events history.</p>
        
        <h4 style="color: #ce9178;">Export for Automation (Optimized)</h4>
        <p>Simplified JSON with coordinates and IDs for automation scripts.</p>
        
        <h3 style="color: #4ec9b0;">🤖 Automation Example</h3>
        <pre style="background: #252526; padding: 10px; color: #d4d4d4;">
import pyautogui
import json

# Load exported data
with open("automation_1234.json") as f:
    data = json.load(f)

# Find and click a button
for window in data["windows"]:
    for btn in window["controls"]["Button"]:
        if "Save" in btn["title"]:
            x, y = btn["center"]
            pyautogui.click(x, y)
        </pre>
        
        <h3 style="color: #4ec9b0;">📁 Log Location</h3>
        <p><code>%USERPROFILE%\\Documents\\Cage\\window_logs\\</code></p>
        
        <h3 style="color: #4ec9b0;">💡 Tips</h3>
        <ul>
            <li>Enable "Auto Refresh" for real-time updates</li>
            <li>Click on a window in the tree to see its controls</li>
            <li>Use center coordinates for reliable clicking</li>
            <li>Export automation data before closing the process</li>
        </ul>
        """
        return self._create_browser(html)


