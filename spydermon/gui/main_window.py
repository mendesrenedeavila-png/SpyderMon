"""
Main Window for SpyderMon - Advanced Process Monitor & Analyzer
English UI with modern UX design
"""

import os
from PyQt6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QTabWidget, QStatusBar, QFileDialog, QMessageBox,
    QLabel, QFrame, QMenu, QMenuBar, QInputDialog
)
from PyQt6.QtCore import Qt, QTimer
from PyQt6.QtGui import QAction, QFont

from spydermon.gui.widgets.file_selector import FileSelector
from spydermon.gui.widgets.controls import ControlPanel
from spydermon.gui.widgets.resources import ResourcePanel
from spydermon.gui.widgets.log_viewer import LogViewer
from spydermon.gui.widgets.metrics import MetricsPanel
from spydermon.gui.widgets.network_viewer import NetworkViewer
from spydermon.gui.widgets.file_viewer import FileAccessViewer
from spydermon.gui.widgets.memory_viewer import MemoryViewer
from spydermon.gui.widgets.pe_viewer import PEAnalysisViewer
from spydermon.gui.widgets.timeline_viewer import TimelineViewer
from spydermon.gui.widgets.dashboard import Dashboard
from spydermon.gui.widgets.help_dialog import HelpDialog

try:
    from spydermon.gui.widgets.report_dialog import ReportDialog
    HAS_REPORT_DIALOG = True
except ImportError:
    HAS_REPORT_DIALOG = False

try:
    from spydermon.gui.widgets.global_search import GlobalSearchDialog
    HAS_GLOBAL_SEARCH = True
except ImportError:
    HAS_GLOBAL_SEARCH = False

try:
    from spydermon.utils.ioc_exporter import IOCExporter
    HAS_IOC_EXPORTER = True
except ImportError:
    HAS_IOC_EXPORTER = False

try:
    from spydermon.utils.project_manager import ProjectManager
    HAS_PROJECT_MANAGER = True
except ImportError:
    HAS_PROJECT_MANAGER = False

from spydermon.gui.styles.theme import apply_dark_theme, get_theme_manager
from spydermon.core.process import ProcessManager

# Reverse Engineering widgets
try:
    from spydermon.gui.widgets.reverse_engineering import ReverseEngineeringWidget
    HAS_RE_WIDGET = True
except ImportError:
    HAS_RE_WIDGET = False

try:
    from spydermon.gui.widgets.window_viewer import WindowViewerWidget
    HAS_WINDOW_VIEWER = True
except ImportError:
    HAS_WINDOW_VIEWER = False

try:
    from spydermon.gui.widgets.virustotal_widget import VirusTotalWidget
    HAS_VT_WIDGET = True
except ImportError:
    HAS_VT_WIDGET = False

try:
    from spydermon.gui.widgets.yara_widget import YaraScannerWidget
    HAS_YARA_WIDGET = True
except ImportError:
    HAS_YARA_WIDGET = False

try:
    from spydermon.gui.widgets.sandbox_widget import SandboxWidget
    HAS_SANDBOX_WIDGET = True
except ImportError:
    HAS_SANDBOX_WIDGET = False

# Optional modules
try:
    from spydermon.utils.registry_monitor import RegistryMonitor
    HAS_REGISTRY = True
except ImportError:
    HAS_REGISTRY = False

try:
    from spydermon.utils.child_tracker import ChildProcessTracker
    HAS_CHILD_TRACKER = True
except ImportError:
    HAS_CHILD_TRACKER = False

try:
    from spydermon.utils.system_diff import SystemDiffAnalyzer
    HAS_SYSTEM_DIFF = True
except ImportError:
    HAS_SYSTEM_DIFF = False

try:
    from spydermon.utils.report_generator import ReportGenerator
    HAS_REPORTS = True
except ImportError:
    HAS_REPORTS = False
try:
    from spydermon.utils.screenshot import ScreenshotCapture
    HAS_SCREENSHOT = True
except ImportError:
    HAS_SCREENSHOT = False

try:
    from spydermon.utils.timeline import EventTimeline, EventType
    HAS_TIMELINE = True
except ImportError:
    HAS_TIMELINE = False

try:
    from spydermon.utils.api_hooker import APIHooker
    HAS_API_HOOKER = True
except ImportError:
    HAS_API_HOOKER = False

try:
    from spydermon.utils.behavior_analyzer import BehaviorAnalyzer
    HAS_BEHAVIOR = True
except ImportError:
    HAS_BEHAVIOR = False



class MainWindow(QMainWindow):
    """Main application window for SpyderMon with modern design."""
    
    def __init__(self):
        super().__init__()
        self.process_manager = ProcessManager()
        
        # Initialize optional modules
        self._registry_monitor = RegistryMonitor() if HAS_REGISTRY else None
        self._child_tracker = ChildProcessTracker() if HAS_CHILD_TRACKER else None
        self._system_diff = SystemDiffAnalyzer() if HAS_SYSTEM_DIFF else None
        self._report_generator = ReportGenerator() if HAS_REPORTS else None
        self._report_generator = ReportGenerator() if HAS_REPORTS else None
        self._screenshot = ScreenshotCapture() if HAS_SCREENSHOT else None
        self._timeline = EventTimeline() if HAS_TIMELINE else None
        self._api_hooker = APIHooker() if HAS_API_HOOKER else None
        self._behavior_analyzer = BehaviorAnalyzer() if HAS_BEHAVIOR else None
        
        self._setup_ui()
        self._setup_menu()
        self._setup_connections()
        self._setup_timeline_integration()
        self._setup_timer()
        apply_dark_theme(self)
    
    def _setup_ui(self):
        """Initialize the user interface."""
        self.setWindowTitle("🔍 SpyderMon - Advanced Process Monitor & Analyzer")
        self.setMinimumSize(950, 700)
        self.resize(1100, 750)
        
        # Central widget
        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(12)
        
        # === TOP SECTION ===
        # Container for header
        header = QFrame()
        header.setStyleSheet("""
            QFrame {
                background-color: #1e1e2e;
                border: 1px solid #2d2d3a;
                border-radius: 6px;
            }
        """)
        header_layout = QVBoxLayout(header)
        header_layout.setContentsMargins(12, 12, 12, 12)
        header_layout.setSpacing(8)
        
        # ROW 1: Logo + File Selector + Status
        row1 = QHBoxLayout()
        row1.setSpacing(12)
        
        # Logo/Title
        title_label = QLabel("🔍 SPYDERMON")
        title_label.setStyleSheet("color: #569cd6; font-size: 16px; font-weight: 700;")
        row1.addWidget(title_label)
        
        # File Selector (Expandable)
        self.file_selector = FileSelector()
        row1.addWidget(self.file_selector, 1)
        
        header_layout.addLayout(row1)
        
        # Separator line
        line = QFrame()
        line.setFrameShape(QFrame.Shape.HLine)
        line.setFrameShadow(QFrame.Shadow.Sunken)
        line.setStyleSheet("background-color: #2d2d3a; max-height: 1px;")
        header_layout.addWidget(line)
        
        # ROW 2: Controls + Resources
        row2 = QHBoxLayout()
        row2.setSpacing(16)
        
        self.control_panel = ControlPanel()
        row2.addWidget(self.control_panel)
        
        # Vertical logical separator
        v_sep = QFrame()
        v_sep.setFrameShape(QFrame.Shape.VLine)
        v_sep.setStyleSheet("background-color: #3c3c3c; width: 1px;")
        row2.addWidget(v_sep)
        
        self.resource_panel = ResourcePanel()
        row2.addWidget(self.resource_panel, 1)
        
        header_layout.addLayout(row2)
        
        layout.addWidget(header)
        
        # Tabs
        self.tabs = QTabWidget()
        self.tabs.setTabPosition(QTabWidget.TabPosition.North)
        self.tabs.setDocumentMode(True)
        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #2d2d3a;
                border-radius: 6px;
                background-color: #1e1e2e;
            }
            QTabBar::tab {
                background-color: #1e1e2e;
                color: #808080;
                padding: 8px 16px;
                margin-right: 2px;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
            }
            QTabBar::tab:selected {
                background-color: #252536;
                color: #d4d4d4;
                border-bottom: 2px solid #569cd6;
            }
            QTabBar::tab:hover {
                color: #d4d4d4;
            }
        """)
        
        # Dashboard - Main overview
        self.dashboard = Dashboard()
        self.tabs.addTab(self.dashboard, "🏠 Overview")
        
        # Logs
        self.log_viewer = LogViewer()
        self.tabs.addTab(self.log_viewer, "📋 Logs")
        
        # Metrics
        self.metrics_panel = MetricsPanel()
        self.tabs.addTab(self.metrics_panel, "📊 Metrics")
        
        # Network
        self.network_viewer = NetworkViewer()
        self.tabs.addTab(self.network_viewer, "🌐 Network")
        
        # Files
        self.file_viewer = FileAccessViewer()
        self.tabs.addTab(self.file_viewer, "📂 Files")
        
        # Memory
        self.memory_viewer = MemoryViewer()
        self.tabs.addTab(self.memory_viewer, "🧠 Memory")
        
        # PE Analysis
        self.pe_viewer = PEAnalysisViewer()
        self.tabs.addTab(self.pe_viewer, "🔍 PE Analysis")
        
        # Timeline
        if HAS_TIMELINE:
             self.timeline_viewer = TimelineViewer()
             if self._timeline:
                 self.timeline_viewer.set_timeline(self._timeline)
                 self._timeline.start() # Start recording events
             self.tabs.addTab(self.timeline_viewer, "📅 Timeline")
        
        # Reverse Engineering
        if HAS_RE_WIDGET:
            self.re_widget = ReverseEngineeringWidget()
            self.tabs.addTab(self.re_widget, "🔧 Reverse Engineering")
        
        # Window Monitor
        if HAS_WINDOW_VIEWER:
            self.window_viewer = WindowViewerWidget()
            self.tabs.addTab(self.window_viewer, "🖼️ Windows")
        
        # VirusTotal
        if HAS_VT_WIDGET:
            self.vt_widget = VirusTotalWidget()
            self.tabs.addTab(self.vt_widget, "🔍 VirusTotal")
        
        # YARA Scanner
        if HAS_YARA_WIDGET:
            self.yara_widget = YaraScannerWidget()
            self.tabs.addTab(self.yara_widget, "🎯 YARA")
        
        # Sandbox
        if HAS_SANDBOX_WIDGET:
            self.sandbox_widget = SandboxWidget()
            self.tabs.addTab(self.sandbox_widget, "🛡️ Sandbox")
             
        # Connect dashboard navigation
        self.dashboard.show_logs.connect(lambda: self.tabs.setCurrentIndex(1))
        self.dashboard.show_metrics.connect(lambda: self.tabs.setCurrentIndex(2))
        self.dashboard.show_network.connect(lambda: self.tabs.setCurrentIndex(3))
        self.dashboard.show_files.connect(lambda: self.tabs.setCurrentIndex(4))
        self.dashboard.show_memory.connect(lambda: self.tabs.setCurrentIndex(5))
        self.dashboard.show_pe.connect(lambda: self.tabs.setCurrentIndex(6))
        
        layout.addWidget(self.tabs, 1)
        
        # Status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self._update_status("✨ Ready to start")
    
    def _setup_menu(self):
        """Create menu bar."""
        menubar = self.menuBar()
        
        # File menu
        file_menu = menubar.addMenu("&File")
        
        open_action = QAction("&Open Executable...", self)
        open_action.setShortcut("Ctrl+O")
        open_action.triggered.connect(self._open_file)
        file_menu.addAction(open_action)
        
        file_menu.addSeparator()
        
        save_project = QAction("&Save Project...", self)
        save_project.setShortcut("Ctrl+S")
        save_project.triggered.connect(self._save_project)
        file_menu.addAction(save_project)
        
        open_project = QAction("Open &Project...", self)
        open_project.setShortcut("Ctrl+Shift+O")
        open_project.triggered.connect(self._open_project)
        file_menu.addAction(open_project)
        
        file_menu.addSeparator()
        
        gen_report = QAction("&Generate Report...", self)
        gen_report.setShortcut("Ctrl+G")
        gen_report.triggered.connect(self._generate_report_dialog)
        file_menu.addAction(gen_report)
        
        file_menu.addSeparator()
        
        export_json = QAction("Export JSON Report", self)
        export_json.triggered.connect(self._export_json)
        file_menu.addAction(export_json)
        
        export_pdf = QAction("Export PDF Report", self)
        export_pdf.triggered.connect(self._export_pdf)
        file_menu.addAction(export_pdf)
        
        export_yara = QAction("Export YARA Rule", self)
        export_yara.triggered.connect(self._export_yara)
        file_menu.addAction(export_yara)
        
        file_menu.addSeparator()
        
        exit_action = QAction("E&xit", self)
        exit_action.setShortcut("Ctrl+Q")
        exit_action.triggered.connect(self.close)
        file_menu.addAction(exit_action)
        
        # Analysis menu
        analysis_menu = menubar.addMenu("&Analysis")
        
        analyze_pe = QAction("Analyze PE File...", self)
        analyze_pe.triggered.connect(self._analyze_pe_file)
        analysis_menu.addAction(analyze_pe)
        
        analysis_menu.addSeparator()
        
        take_snapshot = QAction("Take System Snapshot", self)
        take_snapshot.triggered.connect(self._take_system_snapshot)
        analysis_menu.addAction(take_snapshot)
        
        compare_snapshot = QAction("Compare Snapshots", self)
        compare_snapshot.triggered.connect(self._compare_snapshots)
        analysis_menu.addAction(compare_snapshot)
        
        analysis_menu.addSeparator()
        
        screenshot = QAction("Capture Screenshot", self)
        screenshot.triggered.connect(self._capture_screenshot)
        analysis_menu.addAction(screenshot)
        
        # Tools menu
        tools_menu = menubar.addMenu("&Tools")
        
        vt_action = QAction("Check &VirusTotal", self)
        vt_action.setShortcut("Ctrl+T")
        vt_action.triggered.connect(self._check_virustotal)
        tools_menu.addAction(vt_action)
        
        yara_action = QAction("&YARA Scan", self)
        yara_action.setShortcut("Ctrl+Y")
        yara_action.triggered.connect(self._yara_scan)
        tools_menu.addAction(yara_action)
        
        tools_menu.addSeparator()
        
        sandbox_action = QAction("Launch &Sandbox", self)
        sandbox_action.triggered.connect(self._launch_sandbox)
        tools_menu.addAction(sandbox_action)
        
        # View menu
        view_menu = menubar.addMenu("&View")
        
        self.theme_action = QAction("☀️ Light Theme", self)
        self.theme_action.setShortcut("Ctrl+Shift+T")
        self.theme_action.triggered.connect(self._toggle_theme)
        view_menu.addAction(self.theme_action)
        
        # Edit menu
        edit_menu = menubar.addMenu("&Edit")
        
        search_action = QAction("🔍 Global &Search...", self)
        search_action.setShortcut("Ctrl+F")
        search_action.triggered.connect(self._show_global_search)
        edit_menu.addAction(search_action)
        
        # Export menu (under File - add to existing)
        export_menu = menubar.addMenu("E&xport")
        
        export_misp = QAction("Export to MISP", self)
        export_misp.triggered.connect(lambda: self._export_ioc("misp"))
        export_menu.addAction(export_misp)
        
        export_openioc = QAction("Export to OpenIOC", self)
        export_openioc.triggered.connect(lambda: self._export_ioc("openioc"))
        export_menu.addAction(export_openioc)
        
        export_stix = QAction("Export to STIX 2.1", self)
        export_stix.triggered.connect(lambda: self._export_ioc("stix"))
        export_menu.addAction(export_stix)
        
        # Help menu
        help_menu = menubar.addMenu("&Help")
        
        help_action = QAction("&Help Contents", self)
        help_action.setShortcut("F1")
        help_action.triggered.connect(self._show_help)
        help_menu.addAction(help_action)
        
        help_menu.addSeparator()
        
        about_action = QAction("&About SpyderMon", self)
        about_action.triggered.connect(self._show_about)
        help_menu.addAction(about_action)
    
    def _setup_connections(self):
        """Connect signals and slots."""
        # File selector
        self.file_selector.file_selected.connect(self._on_file_selected)
        
        # Control panel
        self.control_panel.start_clicked.connect(self._start_process)
        self.control_panel.stop_clicked.connect(self._stop_process)
        
        # Resource panel
        self.resource_panel.cpu_limit_changed.connect(self._on_cpu_limit_changed)
        self.resource_panel.memory_limit_changed.connect(self._on_memory_limit_changed)
        
        # Process manager signals
        self.process_manager.log_received.connect(self.log_viewer.append_log)
        self.process_manager.log_received.connect(self._update_dashboard_logs)
        self.process_manager.metrics_updated.connect(self.metrics_panel.update_metrics)
        self.process_manager.metrics_updated.connect(self.dashboard.update_metrics)
        self.process_manager.connections_updated.connect(self.network_viewer.update_connections)
        self.process_manager.connections_updated.connect(self._update_dashboard_network)
        self.process_manager.files_updated.connect(self.file_viewer.update_files)
        self.process_manager.files_updated.connect(self._update_dashboard_files)
        self.process_manager.memory_strings_found.connect(self.memory_viewer.update_strings)
        self.process_manager.memory_strings_found.connect(self._update_dashboard_memory)
        self.process_manager.process_started.connect(self._on_process_started)
        self.process_manager.process_stopped.connect(self._on_process_stopped)
        self.process_manager.error_occurred.connect(self._on_error)
        
        # Memory viewer scan request
        self.memory_viewer.scan_requested.connect(self._scan_memory)
    
    def _setup_timer(self):
        """Setup update timer for metrics."""
        self.update_timer = QTimer()
        self.update_timer.timeout.connect(self._update_metrics)
        self.update_timer.timeout.connect(self._update_files)
        self.update_timer.setInterval(1000)
    
    def _on_file_selected(self, file_path: str):
        """Handle file selection."""
        self._update_status(f"📂 Selected: {os.path.basename(file_path)}")
        self.control_panel.set_start_enabled(True)
        
        # Auto-analyze PE file
        if file_path.lower().endswith(('.exe', '.dll', '.sys')):
            self.pe_viewer.analyze_file(file_path)
            
            # Update dashboard
            if hasattr(self.pe_viewer, '_analysis') and self.pe_viewer._analysis:
                a = self.pe_viewer._analysis
                self.dashboard.update_pe_stats(len(a.imports), len(a.warnings))
    
    def _start_process(self):
        """Start the selected process."""
        file_path = self.file_selector.get_file_path()
        if not file_path:
            QMessageBox.warning(self, "Warning", "Please select an executable first.")
            return
        
        cpu_limit = self.resource_panel.get_cpu_limit()
        memory_limit = self.resource_panel.get_memory_limit()
        
        # Take system snapshot before
        if self._system_diff:
            self._update_status("📸 Taking system snapshot...")
            self._system_diff.take_before_snapshot()
        
        # Take registry baseline
        if self._registry_monitor:
            self._registry_monitor.set_baseline()
        
        # Start process
        self._update_status(f"🚀 Starting: {os.path.basename(file_path)}")
        success = self.process_manager.start(file_path, cpu_limit, memory_limit)
        
        if success:
            self.update_timer.start()
            
            # Start child tracker
            if self._child_tracker and self.process_manager.pid:
                self._child_tracker.start_monitoring(self.process_manager.pid)
    
    def _stop_process(self):
        """Stop the running process."""
        self._update_status("⏹ Stopping process...")
        self.process_manager.stop()
        
        # Stop child tracker
        if self._child_tracker:
            self._child_tracker.stop_monitoring()
        
        # Take system snapshot after
        if self._system_diff:
            self._system_diff.take_after_snapshot()
            diff = self._system_diff.compute_diff()
            if diff and diff.has_changes:
                self._update_status(f"📊 System changes detected: {diff.total_changes}")
    
    def _on_cpu_limit_changed(self, limit: int):
        """Handle CPU limit change."""
        self.process_manager.set_cpu_limit(limit)
        if limit > 0:
            self._update_status(f"⚡ CPU limit set: {limit}%")
    
    def _on_memory_limit_changed(self, limit: int):
        """Handle memory limit change."""
        self.process_manager.set_memory_limit(limit)
        if limit > 0:
            self._update_status(f"💾 Memory limit set: {limit} MB")
    
    def _update_metrics(self):
        """Update metrics display."""
        if self.process_manager.is_running:
            self.process_manager.collect_metrics()
    
    def _update_files(self):
        """Update file access display."""
        if self.process_manager.is_running:
            self.process_manager.collect_files()
    
    def _scan_memory(self):
        """Scan process memory for strings."""
        if self.process_manager.is_running:
            self._update_status("🔍 Scanning memory...")
            self.process_manager.scan_memory(max_strings=500)
            self._update_status("✅ Memory scan complete")
    
    # Dashboard update methods
    def _update_dashboard_logs(self, message: str, level: str):
        """Update dashboard log counter."""
        pass
    
    def _update_dashboard_network(self, connections: list):
        """Update dashboard network stats."""
        hosts = len(set(
            c.raddr.ip for c in connections 
            if hasattr(c, 'raddr') and c.raddr and c.raddr.ip not in ('', '0.0.0.0', '::')
        ))
        self.dashboard.update_network_stats(len(connections), hosts)
    
    def _update_dashboard_files(self, current_files: list, history: list):
        """Update dashboard file counter."""
        self.dashboard.update_file_count(len(current_files))
    
    def _update_dashboard_memory(self, strings: list):
        """Update dashboard memory stats."""
        self.dashboard.update_memory_stats(len(strings))
    
    def _setup_timeline_integration(self):
        """Setup integration between event sources and timeline."""
        if not self._timeline:
            return
            
        # Wire API Hooker
        if self._api_hooker:
            self._api_hooker.add_callback(self._on_api_call)
            
        self._timeline.start()
            
    def _on_api_call(self, call):
        """Handle captured API call."""
        # Add to timeline
        if self._timeline:
            self._timeline.add_api_event(
                call.function, 
                call.module, 
                call.arguments,
                timestamp=call.timestamp
            )
            
        # Analyze behavior
        if self._behavior_analyzer:
            self._behavior_analyzer.analyze_api_call(call.function, call.arguments)
            
    def _on_process_started(self):
        """Handle process start event."""
        self._update_status(f"🚀 Started: {os.path.basename(str(self.file_selector.get_file_path()))}")
        self.control_panel.set_running_state(True)
        self.dashboard.set_process_running(True)
        
        if self._timeline:
            self._timeline.add_event(
                EventType.PROCESS_START, 
                "Process", 
                f"Process started: {self.file_selector.get_file_path()}"
            )
            
        if self._api_hooker and self.process_manager.pid:
            threading.Thread(target=self._api_hooker.attach, args=(self.process_manager.pid,), daemon=True).start()

    def _on_process_stopped(self):
        """Handle process stop event."""
        self._update_status("⏹ Stopped")
        self.control_panel.set_running_state(False)
        self.update_timer.stop()
        self.dashboard.set_process_running(False)
        
        if self._timeline:
            self._timeline.add_event(
                EventType.PROCESS_STOP, 
                "Process", 
                "Process stopped"
            )
            
        if self._api_hooker:
            self._api_hooker.detach()
            
        # Update PE analysis if needed
        if hasattr(self, 'pe_viewer'):
            pass # Keep existing logic if any

    def _on_error(self, error: str):
        """Handle error event."""
        self._update_status(f"❌ Error: {error}")
        QMessageBox.critical(self, "Error", error)
    
    def _update_status(self, message: str):
        """Update status bar."""
        self.status_bar.showMessage(message)
    
    # Menu actions
    def _open_file(self):
        """Open file dialog."""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select Executable",
            "", "Executables (*.exe *.dll *.sys);;All Files (*.*)"
        )
        if file_path:
            self.file_selector.set_file_path(file_path)
    
    def _analyze_pe_file(self):
        """Analyze a PE file without executing."""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Select PE File to Analyze",
            "", "Executables (*.exe *.dll *.sys);;All Files (*.*)"
        )
        if file_path:
            self.pe_viewer.analyze_file(file_path)
            self.tabs.setCurrentIndex(6)  # Switch to PE tab
    
    def _export_json(self):
        """Export JSON report."""
        if not self._report_generator:
            QMessageBox.warning(self, "Warning", "Report generator not available")
            return
        
        data = self._collect_analysis_data()
        filepath = self._report_generator.generate_json_report(data)
        QMessageBox.information(self, "Export Complete", f"JSON report saved:\n{filepath}")
    
    def _export_pdf(self):
        """Export PDF report."""
        if not self._report_generator:
            QMessageBox.warning(self, "Warning", "Report generator not available. Install reportlab.")
            return
        
        data = self._collect_analysis_data()
        filepath = self._report_generator.generate_pdf_report(data)
        if filepath:
            QMessageBox.information(self, "Export Complete", f"PDF report saved:\n{filepath}")
    
    def _export_yara(self):
        """Export YARA rule."""
        if not self._report_generator:
            QMessageBox.warning(self, "Warning", "Report generator not available")
            return
        
        data = self._collect_analysis_data()
        filepath = self._report_generator.generate_yara_rule(data)
        QMessageBox.information(self, "Export Complete", f"YARA rule saved:\n{filepath}")
    
    def _take_system_snapshot(self):
        """Take system snapshot manually."""
        if not self._system_diff:
            QMessageBox.warning(self, "Warning", "System diff not available")
            return
        
        self._system_diff.take_before_snapshot()
        self._update_status("📸 System snapshot taken")
    
    def _compare_snapshots(self):
        """Compare system snapshots."""
        if not self._system_diff:
            QMessageBox.warning(self, "Warning", "System diff not available")
            return
        
        self._system_diff.take_after_snapshot()
        diff = self._system_diff.compute_diff()
        
        if diff and diff.has_changes:
            msg = f"Changes detected:\n\n"
            msg += f"Files: {len(diff.file_changes)}\n"
            msg += f"Registry: {len(diff.registry_changes)}\n"
            msg += f"Services: {len(diff.service_changes)}"
            QMessageBox.information(self, "System Diff", msg)
        else:
            QMessageBox.information(self, "System Diff", "No changes detected")
    
    def _capture_screenshot(self):
        """Capture screenshot."""
        if not self._screenshot or not self._screenshot.available:
            QMessageBox.warning(self, "Warning", "Screenshot not available. Install Pillow.")
            return
        
        if self.process_manager.is_running and self.process_manager.pid:
            self._screenshot.capture_process_window(self.process_manager.pid)
        else:
            self._screenshot.capture_screen()
        
        self._update_status("📷 Screenshot captured")
    
    def _generate_report_dialog(self):
        """Open report generation dialog."""
        if not HAS_REPORT_DIALOG:
            QMessageBox.warning(self, "Not Available", "Report dialog not available")
            return
        
        analysis_data = self._collect_analysis_data()
        dialog = ReportDialog(analysis_data, self)
        dialog.exec()
    
    def _collect_analysis_data(self) -> dict:
        """Collect all analysis data for reports."""
        data = {
            "timestamp": str(__import__('datetime').datetime.now()),
            "file_info": {},
            "security": {},
            "warnings": [],
            "network": {},
            "strings": []
        }
        
        # PE Analysis
        if hasattr(self.pe_viewer, '_analysis') and self.pe_viewer._analysis:
            a = self.pe_viewer._analysis
            data["file_info"] = {
                "name": os.path.basename(a.file_path),
                "path": a.file_path,
                "size": a.file_size,
                "type": a.file_type,
                "architecture": a.architecture,
                "md5": a.hash_info.md5,
                "sha256": a.hash_info.sha256,
                "imphash": a.hash_info.imphash
            }
            data["security"] = {
                "aslr": a.security_info.aslr,
                "dep": a.security_info.dep,
                "cfg": a.security_info.cfg,
                "signed": a.is_signed,
                "packed": a.is_packed
            }
            data["warnings"] = a.warnings
            data["strings"] = a.interesting_strings
            data["pe"] = {"imphash": a.hash_info.imphash}
        
        return data
    
    def _check_virustotal(self):
        """Check current file on VirusTotal."""
        if not HAS_VT_WIDGET:
            QMessageBox.warning(self, "Warning", "VirusTotal widget not available")
            return
        
        file_path = self.file_selector.get_file_path()
        if file_path:
            self.vt_widget.set_file(file_path)
        
        # Find VT tab index
        for i in range(self.tabs.count()):
            if "VirusTotal" in self.tabs.tabText(i):
                self.tabs.setCurrentIndex(i)
                break
    
    def _yara_scan(self):
        """Scan current file with YARA rules."""
        if not HAS_YARA_WIDGET:
            QMessageBox.warning(self, "Warning", "YARA widget not available")
            return
        
        file_path = self.file_selector.get_file_path()
        if file_path:
            self.yara_widget.set_file(file_path)
        
        # Find YARA tab index
        for i in range(self.tabs.count()):
            if "YARA" in self.tabs.tabText(i):
                self.tabs.setCurrentIndex(i)
                break
    
    def _launch_sandbox(self):
        """Open Sandbox tab with current file."""
        if not HAS_SANDBOX_WIDGET:
            QMessageBox.warning(self, "Warning", "Sandbox widget not available")
            return
        
        file_path = self.file_selector.get_file_path()
        if file_path:
            self.sandbox_widget.set_file(file_path)
        
        # Find Sandbox tab index
        for i in range(self.tabs.count()):
            if "Sandbox" in self.tabs.tabText(i):
                self.tabs.setCurrentIndex(i)
                break
    
    def _toggle_theme(self):
        """Toggle between dark and light themes."""
        theme_manager = get_theme_manager()
        new_theme = theme_manager.toggle()
        
        # Update menu text
        if new_theme == "light":
            self.theme_action.setText("🌙 Dark Theme")
        else:
            self.theme_action.setText("☀️ Light Theme")
        
        self._update_status(f"Theme changed to {new_theme}")
    
    def _show_global_search(self):
        """Show global search dialog."""
        if not HAS_GLOBAL_SEARCH:
            QMessageBox.warning(self, "Not Available", "Global search not available")
            return
        
        analysis_data = self._collect_analysis_data()
        dialog = GlobalSearchDialog(analysis_data, self)
        dialog.exec()
    
    def _export_ioc(self, format_type: str):
        """Export IOCs to specified format (misp, openioc, stix)."""
        if not HAS_IOC_EXPORTER:
            QMessageBox.warning(self, "Not Available", "IOC exporter not available")
            return
        
        analysis_data = self._collect_analysis_data()
        exporter = IOCExporter(analysis_data)
        
        # Get output path
        extensions = {"misp": ".json", "openioc": ".ioc", "stix": ".json"}
        default_ext = extensions.get(format_type, ".json")
        
        from PyQt6.QtWidgets import QFileDialog
        file_name = self.file_selector.get_file_path()
        base_name = os.path.basename(file_name) if file_name else "analysis"
        
        default_dir = os.path.join(os.path.expanduser("~"), "Documents", "Cage", "exports")
        os.makedirs(default_dir, exist_ok=True)
        default_path = os.path.join(default_dir, f"{base_name}_{format_type}{default_ext}")
        
        file_path, _ = QFileDialog.getSaveFileName(
            self, f"Export to {format_type.upper()}",
            default_path, f"{format_type.upper()} Files (*{default_ext})"
        )
        
        if not file_path:
            return
        
        try:
            if format_type == "misp":
                exporter.export_misp(file_path)
            elif format_type == "openioc":
                exporter.export_openioc(file_path)
            elif format_type == "stix":
                exporter.export_stix(file_path)
            
            QMessageBox.information(self, "Success", f"Exported to:\n{file_path}")
            self._update_status(f"Exported {format_type.upper()}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Export failed:\n{e}")
    
    def _save_project(self):
        """Save current analysis as a project."""
        if not HAS_PROJECT_MANAGER:
            QMessageBox.warning(self, "Not Available", "Project manager not available")
            return
        
        file_path = self.file_selector.get_file_path()
        if not file_path:
            QMessageBox.warning(self, "No File", "Please open a file first.")
            return
        
        # Get project name
        from PyQt6.QtWidgets import QInputDialog
        base_name = os.path.basename(file_path)
        name, ok = QInputDialog.getText(
            self, "Save Project",
            "Project name:",
            text=f"Analysis_{base_name}"
        )
        
        if not ok or not name:
            return
        
        try:
            pm = ProjectManager()
            analysis_data = self._collect_analysis_data()
            path = pm.save_project(name, analysis_data, file_path)
            QMessageBox.information(self, "Success", f"Project saved:\n{path}")
            self._update_status(f"Project saved: {name}")
        except Exception as e:
            QMessageBox.critical(self, "Error", f"Could not save project:\n{e}")
    
    def _open_project(self):
        """Open a saved project."""
        if not HAS_PROJECT_MANAGER:
            QMessageBox.warning(self, "Not Available", "Project manager not available")
            return
        
        from PyQt6.QtWidgets import QFileDialog
        pm = ProjectManager()
        
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Open Project",
            pm.get_projects_dir(),
            "Cage Projects (*.cage);;All Files (*.*)"
        )
        
        if not file_path:
            return
        
        project = pm.load_project(file_path)
        if project:
            # Load the file
            if os.path.exists(project.file_path):
                self.file_selector.set_file(project.file_path)
            QMessageBox.information(
                self, "Project Loaded",
                f"Loaded project: {project.name}\n\n"
                f"File: {project.file_path}"
            )
            self._update_status(f"Loaded project: {project.name}")
        else:
            QMessageBox.critical(self, "Error", "Could not load project")
    
    def _show_help(self):
        """Show help dialog."""
        dialog = HelpDialog(self)
        dialog.exec()
    
    def _show_about(self):
        """Show about dialog."""
        QMessageBox.about(
            self,
            "About SpyderMon",
            "<h2>🔍 SpyderMon</h2>"
            "<p>Advanced Process Monitor & Analyzer for Windows</p>"
            "<p>Version 1.0.0</p>"
            "<hr>"
            "<p><b>Features:</b></p>"
            "<ul>"
            "<li>Real-time process monitoring</li>"
            "<li>PE file analysis with security detection</li>"
            "<li>Network connection tracking</li>"
            "<li>Memory string extraction</li>"
            "<li>Reverse engineering tools</li>"
            "<li>YARA rule scanning</li>"
            "<li>VirusTotal integration</li>"
            "<li>System diff analysis</li>"
            "<li>Comprehensive reporting (JSON/PDF/HTML/YARA)</li>"
            "</ul>"
            "<hr>"
            "<p>MIT License</p>"
            "<p><small>Built for security researchers and malware analysts</small></p>"
        )
    
    def closeEvent(self, event):
        """Handle window close event."""
        if self.process_manager.is_running:
            reply = QMessageBox.question(
                self, "Confirm Exit",
                "A process is still running. Stop it and exit?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No
            )
            if reply == QMessageBox.StandardButton.Yes:
                self.process_manager.stop()
                event.accept()
            else:
                event.ignore()
        else:
            event.accept()


