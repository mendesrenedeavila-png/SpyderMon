"""
Metrics panel widget for Cage - Improved Layout
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel,
    QPushButton, QGridLayout, QFrame, QSplitter
)
from PyQt6.QtCore import pyqtSignal, Qt
from collections import deque

try:
    import pyqtgraph as pg
    HAS_PYQTGRAPH = True
except ImportError:
    HAS_PYQTGRAPH = False


class MetricsPanel(QWidget):
    """Widget for displaying process metrics with improved layout."""
    
    pause_toggled = pyqtSignal(bool)
    
    MAX_POINTS = 60  # 60 seconds of data
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._is_paused = False
        self._cpu_data = deque(maxlen=self.MAX_POINTS)
        self._mem_data = deque(maxlen=self.MAX_POINTS)
        self._time_data = deque(maxlen=self.MAX_POINTS)
        self._time_counter = 0
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # Top section: Toolbar + Cards in one row
        top_section = QHBoxLayout()
        top_section.setSpacing(12)
        
        # Metrics cards (compact, in a row)
        cards_widget = QWidget()
        cards_layout = QHBoxLayout(cards_widget)
        cards_layout.setContentsMargins(0, 0, 0, 0)
        cards_layout.setSpacing(8)
        
        # CPU
        self.cpu_value = self._create_compact_metric("🔥 CPU", "0%", "#569cd6")
        cards_layout.addWidget(self.cpu_value)
        
        # Memory
        self.mem_value = self._create_compact_metric("💾 RAM", "0 MB", "#9b59b6")
        cards_layout.addWidget(self.mem_value)
        
        # Threads
        self.threads_value = self._create_compact_metric("🧵 Threads", "0", "#4ec9b0")
        cards_layout.addWidget(self.threads_value)
        
        # I/O
        self.io_value = self._create_compact_metric("📁 I/O", "0/0 KB", "#ce9178")
        cards_layout.addWidget(self.io_value)
        
        # Network
        self.net_value = self._create_compact_metric("🌐 Network", "↑ 0 ↓ 0", "#dcdcaa")
        cards_layout.addWidget(self.net_value)
        
        top_section.addWidget(cards_widget, 1)
        
        # Control buttons
        self.pause_btn = QPushButton("⏸")
        self.pause_btn.setCheckable(True)
        self.pause_btn.setFixedSize(36, 36)
        self.pause_btn.clicked.connect(self._toggle_pause)
        self.pause_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.pause_btn.setToolTip("Pause/Resume collection")
        self.pause_btn.setStyleSheet("""
            QPushButton {
                background-color: #5a4a2d;
                border: 1px solid #7a6a3d;
                border-radius: 6px;
                color: #d4b878;
                font-size: 14px;
            }
            QPushButton:hover {
                background-color: #6a5a3d;
            }
            QPushButton:checked {
                background-color: #2d5a3d;
                border-color: #3d7a4d;
                color: #98d4a8;
            }
        """)
        top_section.addWidget(self.pause_btn)
        
        self.reset_btn = QPushButton("🔄")
        self.reset_btn.setFixedSize(36, 36)
        self.reset_btn.clicked.connect(self._reset_data)
        self.reset_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.reset_btn.setToolTip("Reset data")
        self.reset_btn.setStyleSheet("""
            QPushButton {
                background-color: #333337;
                border: 1px solid #3c3c3c;
                border-radius: 6px;
                color: #808080;
                font-size: 14px;
            }
            QPushButton:hover {
                background-color: #3c3c40;
                color: #d4d4d4;
            }
        """)
        top_section.addWidget(self.reset_btn)
        
        layout.addLayout(top_section)
        
        # Charts section (takes remaining space)
        if HAS_PYQTGRAPH:
            self._setup_charts(layout)
        else:
            no_charts = QLabel("📊 Install pyqtgraph for charts")
            no_charts.setAlignment(Qt.AlignmentFlag.AlignCenter)
            no_charts.setStyleSheet("color: #808080; font-size: 12px;")
            layout.addWidget(no_charts, 1)
    
    def _create_compact_metric(self, label: str, initial: str, color: str) -> QFrame:
        """Create a compact metric display."""
        frame = QFrame()
        frame.setStyleSheet(f"""
            QFrame {{
                background-color: #252526;
                border: 1px solid #3c3c3c;
                border-radius: 6px;
                border-left: 3px solid {color};
            }}
        """)
        
        layout = QHBoxLayout(frame)
        layout.setContentsMargins(10, 6, 10, 6)
        layout.setSpacing(8)
        
        label_widget = QLabel(label)
        label_widget.setStyleSheet("color: #808080; font-size: 11px;")
        layout.addWidget(label_widget)
        
        value_widget = QLabel(initial)
        value_widget.setObjectName("value")
        value_widget.setStyleSheet(f"""
            font-size: 16px;
            font-weight: bold;
            color: {color};
        """)
        value_widget.setAlignment(Qt.AlignmentFlag.AlignRight)
        layout.addWidget(value_widget)
        
        return frame
    
    def _setup_charts(self, layout):
        """Setup pyqtgraph charts - side by side."""
        # Configure pyqtgraph
        pg.setConfigOptions(antialias=True, background='#1a1a1a', foreground='#d4d4d4')
        
        # Charts in horizontal layout
        charts_widget = QWidget()
        charts_layout = QHBoxLayout(charts_widget)
        charts_layout.setContentsMargins(0, 0, 0, 0)
        charts_layout.setSpacing(8)
        
        # CPU chart
        cpu_container = QFrame()
        cpu_container.setStyleSheet("""
            QFrame {
                background-color: #1a1a1a;
                border: 1px solid #3c3c3c;
                border-radius: 6px;
            }
        """)
        cpu_layout = QVBoxLayout(cpu_container)
        cpu_layout.setContentsMargins(4, 4, 4, 4)
        
        self.cpu_plot = pg.PlotWidget()
        self.cpu_plot.setTitle("CPU (%)", color='#569cd6', size='11pt')
        self.cpu_plot.setYRange(0, 100)
        self.cpu_plot.showGrid(x=True, y=True, alpha=0.15)
        self.cpu_plot.getAxis('left').setTextPen('#808080')
        self.cpu_plot.getAxis('bottom').setTextPen('#808080')
        self.cpu_plot.setLabel('left', '%')
        self.cpu_plot.setLabel('bottom', 's')
        
        self.cpu_curve = self.cpu_plot.plot(
            pen=pg.mkPen('#569cd6', width=2),
            fillLevel=0,
            brush=pg.mkBrush('#569cd630')
        )
        cpu_layout.addWidget(self.cpu_plot)
        charts_layout.addWidget(cpu_container)
        
        # Memory chart
        mem_container = QFrame()
        mem_container.setStyleSheet("""
            QFrame {
                background-color: #1a1a1a;
                border: 1px solid #3c3c3c;
                border-radius: 6px;
            }
        """)
        mem_layout = QVBoxLayout(mem_container)
        mem_layout.setContentsMargins(4, 4, 4, 4)
        
        self.mem_plot = pg.PlotWidget()
        self.mem_plot.setTitle("Memory (MB)", color='#9b59b6', size='11pt')
        self.mem_plot.showGrid(x=True, y=True, alpha=0.15)
        self.mem_plot.getAxis('left').setTextPen('#808080')
        self.mem_plot.getAxis('bottom').setTextPen('#808080')
        self.mem_plot.setLabel('left', 'MB')
        self.mem_plot.setLabel('bottom', 's')
        
        self.mem_curve = self.mem_plot.plot(
            pen=pg.mkPen('#9b59b6', width=2),
            fillLevel=0,
            brush=pg.mkBrush('#9b59b630')
        )
        mem_layout.addWidget(self.mem_plot)
        charts_layout.addWidget(mem_container)
        
        layout.addWidget(charts_widget, 1)
    
    def _toggle_pause(self, checked: bool):
        """Toggle metrics collection pause state."""
        self._is_paused = checked
        if checked:
            self.pause_btn.setText("▶")
            self.pause_btn.setToolTip("Resume collection")
        else:
            self.pause_btn.setText("⏸")
            self.pause_btn.setToolTip("Pause collection")
        
        self.pause_toggled.emit(checked)
    
    def _reset_data(self):
        """Reset all collected data."""
        self._cpu_data.clear()
        self._mem_data.clear()
        self._time_data.clear()
        self._time_counter = 0
        
        # Reset displayed values
        self._update_metric_value(self.cpu_value, "0%")
        self._update_metric_value(self.mem_value, "0 MB")
        self._update_metric_value(self.threads_value, "0")
        self._update_metric_value(self.io_value, "0/0 KB")
        self._update_metric_value(self.net_value, "↑ 0 ↓ 0")
        
        if HAS_PYQTGRAPH:
            self.cpu_curve.setData([], [])
            self.mem_curve.setData([], [])
    
    def _update_metric_value(self, frame: QFrame, value: str):
        """Update a metric value in a compact card."""
        value_label = frame.findChild(QLabel, "value")
        if value_label:
            value_label.setText(value)
    
    def update_metrics(self, cpu: float, memory_mb: float, threads: int = 0, 
                      io_read_kb: float = 0, io_write_kb: float = 0,
                      net_sent_kb: float = 0, net_recv_kb: float = 0):
        """Update metrics display with new values including network."""
        # Update current values
        self._update_metric_value(self.cpu_value, f"{cpu:.1f}%")
        self._update_metric_value(self.mem_value, f"{memory_mb:.0f} MB")
        self._update_metric_value(self.threads_value, str(threads))
        self._update_metric_value(self.io_value, f"{io_read_kb:.0f}/{io_write_kb:.0f}")
        self._update_metric_value(self.net_value, f"↑{net_sent_kb:.0f} ↓{net_recv_kb:.0f}")
        
        if self._is_paused:
            return
        
        # Update chart data
        self._time_counter += 1
        self._time_data.append(self._time_counter)
        self._cpu_data.append(cpu)
        self._mem_data.append(memory_mb)
        
        if HAS_PYQTGRAPH:
            self.cpu_curve.setData(list(self._time_data), list(self._cpu_data))
            self.mem_curve.setData(list(self._time_data), list(self._mem_data))
    
    def is_paused(self) -> bool:
        """Return whether metrics collection is paused."""
        return self._is_paused



