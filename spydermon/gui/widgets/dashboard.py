"""
Dashboard widget - Main overview panel for Cage
Modern UX with consolidated stats and drill-down navigation
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QFrame,
    QPushButton, QGridLayout, QProgressBar
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont


class StatCard(QFrame):
    """Compact statistics card with click navigation."""
    
    clicked = pyqtSignal()
    
    def __init__(self, icon: str, title: str, value: str = "0", 
                 color: str = "#569cd6", parent=None):
        super().__init__(parent)
        self._color = color
        self._setup_ui(icon, title, value, color)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setMinimumSize(130, 75)
        self.setToolTip(f"Click to view {title} details")
    
    def _setup_ui(self, icon: str, title: str, value: str, color: str):
        self.setStyleSheet(f"""
            StatCard {{
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #2d2d3a, stop:1 #1e1e2e);
                border: 1px solid #3a3a4a;
                border-radius: 10px;
            }}
            StatCard:hover {{
                border-color: {color};
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #36364a, stop:1 #28283a);
            }}
        """)
        
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(6)
        
        # Header
        header = QHBoxLayout()
        header.setSpacing(8)
        
        icon_label = QLabel(icon)
        icon_label.setStyleSheet("font-size: 18px; background: transparent;")
        header.addWidget(icon_label)
        
        title_label = QLabel(title)
        title_label.setStyleSheet("color: #9898a8; font-size: 11px; background: transparent;")
        header.addWidget(title_label)
        header.addStretch()
        
        layout.addLayout(header)
        
        # Value
        self.value_label = QLabel(value)
        self.value_label.setStyleSheet(f"""
            color: {color}; 
            font-size: 22px; 
            font-weight: 700; 
            background: transparent;
        """)
        layout.addWidget(self.value_label)
    
    def set_value(self, value: str):
        self.value_label.setText(value)
    
    def mousePressEvent(self, event):
        self.clicked.emit()
        super().mousePressEvent(event)


class ProcessStatusCard(QFrame):
    """Process status display with metrics bars."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
    
    def _setup_ui(self):
        self.setStyleSheet("""
            ProcessStatusCard {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #1a1a2e, stop:1 #16213e);
                border: 1px solid #3a3a5a;
                border-radius: 12px;
            }
        """)
        self.setMinimumHeight(70)
        
        layout = QHBoxLayout(self)
        layout.setContentsMargins(20, 14, 20, 14)
        layout.setSpacing(20)
        
        # Status indicator
        self.status_dot = QLabel("●")
        self.status_dot.setStyleSheet("color: #606060; font-size: 22px; background: transparent;")
        self.status_dot.setToolTip("Process status indicator")
        layout.addWidget(self.status_dot)
        
        # Process info
        info_layout = QVBoxLayout()
        info_layout.setSpacing(3)
        
        self.process_name = QLabel("No Process")
        self.process_name.setStyleSheet("""
            color: #e4e4e4; 
            font-size: 15px; 
            font-weight: 600;
            background: transparent;
        """)
        info_layout.addWidget(self.process_name)
        
        self.process_path = QLabel("Select an executable to start")
        self.process_path.setStyleSheet("color: #707080; font-size: 11px; background: transparent;")
        info_layout.addWidget(self.process_path)
        
        layout.addLayout(info_layout, 1)
        
        # CPU bar
        cpu_container = QVBoxLayout()
        cpu_container.setSpacing(3)
        
        self.cpu_label = QLabel("CPU")
        self.cpu_label.setStyleSheet("color: #707080; font-size: 10px; background: transparent;")
        cpu_container.addWidget(self.cpu_label)
        
        self.cpu_bar = QProgressBar()
        self.cpu_bar.setFixedSize(70, 8)
        self.cpu_bar.setTextVisible(False)
        self.cpu_bar.setStyleSheet("""
            QProgressBar {
                background-color: #252535;
                border-radius: 4px;
                border: none;
            }
            QProgressBar::chunk {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #569cd6, stop:1 #4ec9b0);
                border-radius: 4px;
            }
        """)
        self.cpu_bar.setToolTip("CPU usage")
        cpu_container.addWidget(self.cpu_bar)
        layout.addLayout(cpu_container)
        
        # Memory bar
        mem_container = QVBoxLayout()
        mem_container.setSpacing(3)
        
        self.mem_label = QLabel("RAM")
        self.mem_label.setStyleSheet("color: #707080; font-size: 10px; background: transparent;")
        mem_container.addWidget(self.mem_label)
        
        self.mem_bar = QProgressBar()
        self.mem_bar.setFixedSize(70, 8)
        self.mem_bar.setTextVisible(False)
        self.mem_bar.setStyleSheet("""
            QProgressBar {
                background-color: #252535;
                border-radius: 4px;
                border: none;
            }
            QProgressBar::chunk {
                background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #9b59b6, stop:1 #ce9178);
                border-radius: 4px;
            }
        """)
        self.mem_bar.setToolTip("Memory usage")
        mem_container.addWidget(self.mem_bar)
        layout.addLayout(mem_container)
    
    def set_running(self, name: str, path: str):
        self.status_dot.setStyleSheet("color: #00d26a; font-size: 22px; background: transparent;")
        self.status_dot.setToolTip("Process running")
        self.process_name.setText(name)
        self.process_path.setText(path if len(path) < 60 else "..." + path[-57:])
    
    def set_stopped(self):
        self.status_dot.setStyleSheet("color: #606060; font-size: 22px; background: transparent;")
        self.status_dot.setToolTip("No process running")
        self.process_name.setText("Process Stopped")
        self.process_path.setText("Select an executable to start")
        self.cpu_bar.setValue(0)
        self.mem_bar.setValue(0)
        self.cpu_label.setText("CPU")
        self.mem_label.setText("RAM")
    
    def update_metrics(self, cpu: float, memory_mb: float):
        self.cpu_bar.setValue(min(int(cpu), 100))
        self.cpu_label.setText(f"CPU {cpu:.0f}%")
        mem_percent = min(int(memory_mb / 160), 100)
        self.mem_bar.setValue(mem_percent)
        self.mem_label.setText(f"RAM {memory_mb:.0f}MB")


class Dashboard(QWidget):
    """Main dashboard with overview statistics and navigation."""
    
    # Navigation signals
    show_logs = pyqtSignal()
    show_metrics = pyqtSignal()
    show_network = pyqtSignal()
    show_files = pyqtSignal()
    show_memory = pyqtSignal()
    show_pe = pyqtSignal()
    show_registry = pyqtSignal()
    show_processes = pyqtSignal()
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(16)
        
        # Process status
        self.process_card = ProcessStatusCard()
        layout.addWidget(self.process_card)
        
        # Stats grid
        stats_grid = QGridLayout()
        stats_grid.setSpacing(12)
        
        # Row 1 - Execution
        self.log_card = StatCard("📋", "Logs", "0", "#4ec9b0")
        self.log_card.clicked.connect(self.show_logs.emit)
        stats_grid.addWidget(self.log_card, 0, 0)
        
        self.io_card = StatCard("💾", "I/O", "0 KB", "#ce9178")
        self.io_card.clicked.connect(self.show_metrics.emit)
        stats_grid.addWidget(self.io_card, 0, 1)
        
        self.threads_card = StatCard("🧵", "Threads", "0", "#dcdcaa")
        self.threads_card.clicked.connect(self.show_metrics.emit)
        stats_grid.addWidget(self.threads_card, 0, 2)
        
        # Row 2 - Network & Files
        self.network_card = StatCard("🌐", "Connections", "0", "#569cd6")
        self.network_card.clicked.connect(self.show_network.emit)
        stats_grid.addWidget(self.network_card, 1, 0)
        
        self.hosts_card = StatCard("🖥", "Hosts", "0", "#4ec9b0")
        self.hosts_card.clicked.connect(self.show_network.emit)
        stats_grid.addWidget(self.hosts_card, 1, 1)
        
        self.files_card = StatCard("📂", "Files", "0", "#9b59b6")
        self.files_card.clicked.connect(self.show_files.emit)
        stats_grid.addWidget(self.files_card, 1, 2)
        
        # Row 3 - Analysis
        self.strings_card = StatCard("🔤", "Strings", "0", "#dcdcaa")
        self.strings_card.clicked.connect(self.show_memory.emit)
        stats_grid.addWidget(self.strings_card, 2, 0)
        
        self.imports_card = StatCard("📥", "Imports", "0", "#ce9178")
        self.imports_card.clicked.connect(self.show_pe.emit)
        stats_grid.addWidget(self.imports_card, 2, 1)
        
        self.warnings_card = StatCard("⚠️", "Warnings", "0", "#e94560")
        self.warnings_card.clicked.connect(self.show_pe.emit)
        stats_grid.addWidget(self.warnings_card, 2, 2)
        
        layout.addLayout(stats_grid)
        
        # Hint
        hint = QLabel("💡 Click any card to view details")
        hint.setStyleSheet("color: #505060; font-size: 11px; font-style: italic;")
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(hint)
        
        layout.addStretch()
    
    def update_metrics(self, cpu: float, memory_mb: float, threads: int, 
                       io_read: float, io_write: float, net_sent: float, net_recv: float):
        self.process_card.update_metrics(cpu, memory_mb)
        self.threads_card.set_value(str(threads))
        self.io_card.set_value(f"{io_read + io_write:.0f} KB")
    
    def update_log_count(self, count: int):
        self.log_card.set_value(str(count))
    
    def update_network_stats(self, connections: int, hosts: int):
        self.network_card.set_value(str(connections))
        self.hosts_card.set_value(str(hosts))
    
    def update_file_count(self, count: int):
        self.files_card.set_value(str(count))
    
    def update_memory_stats(self, strings: int):
        self.strings_card.set_value(str(strings))
    
    def update_pe_stats(self, imports: int, warnings: int):
        self.imports_card.set_value(str(imports))
        self.warnings_card.set_value(str(warnings))
    
    def set_process_running(self, name: str, path: str):
        self.process_card.set_running(name, path)
    
    def set_process_stopped(self):
        self.process_card.set_stopped()


