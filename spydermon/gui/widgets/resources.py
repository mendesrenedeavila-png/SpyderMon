"""
Resource panel widget for Cage - Wider sliders (Compact)
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QSlider, QLabel, 
    QSpinBox, QCheckBox, QFrame
)
from PyQt6.QtCore import pyqtSignal, Qt


class ResourcePanel(QWidget):
    """Widget for resource limit controls with compact horizontal design."""
    
    cpu_limit_changed = pyqtSignal(int)
    memory_limit_changed = pyqtSignal(int)
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(16)
        
        # --- CPU Section ---
        cpu_layout = QHBoxLayout()
        cpu_layout.setSpacing(8)
        
        self.cpu_enabled = QCheckBox("Limit CPU:")
        self.cpu_enabled.stateChanged.connect(self._on_cpu_enabled_changed)
        self.cpu_enabled.setStyleSheet("color: #d4d4d4;")
        cpu_layout.addWidget(self.cpu_enabled)
        
        self.cpu_slider = QSlider(Qt.Orientation.Horizontal)
        self.cpu_slider.setRange(10, 100)
        self.cpu_slider.setValue(100)
        self.cpu_slider.setEnabled(False)
        self.cpu_slider.setFixedWidth(120)
        self.cpu_slider.valueChanged.connect(self._on_cpu_changed)
        cpu_layout.addWidget(self.cpu_slider)
        
        self.cpu_label = QLabel("100%")
        self.cpu_label.setStyleSheet("color: #569cd6; font-weight: bold; min-width: 35px;")
        cpu_layout.addWidget(self.cpu_label)
        
        layout.addLayout(cpu_layout)
        
        # Separator
        sep = QFrame()
        sep.setFrameShape(QFrame.Shape.VLine)
        sep.setFrameShadow(QFrame.Shadow.Sunken)
        sep.setStyleSheet("background-color: #3c3c3c; max-height: 20px;")
        layout.addWidget(sep)
        
        # --- Memory Section ---
        mem_layout = QHBoxLayout()
        mem_layout.setSpacing(8)
        
        self.mem_enabled = QCheckBox("Limit Mem:")
        self.mem_enabled.stateChanged.connect(self._on_mem_enabled_changed)
        self.mem_enabled.setStyleSheet("color: #d4d4d4;")
        mem_layout.addWidget(self.mem_enabled)
        
        self.mem_slider = QSlider(Qt.Orientation.Horizontal)
        self.mem_slider.setRange(64, 4096)
        self.mem_slider.setValue(1024)
        self.mem_slider.setTickInterval(512)
        self.mem_slider.setEnabled(False)
        self.mem_slider.setFixedWidth(120)
        self.mem_slider.valueChanged.connect(self._on_mem_slider_changed)
        mem_layout.addWidget(self.mem_slider)
        
        self.mem_spinbox = QSpinBox()
        self.mem_spinbox.setRange(64, 16384)
        self.mem_spinbox.setValue(1024)
        self.mem_spinbox.setSuffix(" MB")
        self.mem_spinbox.setEnabled(False)
        self.mem_spinbox.valueChanged.connect(self._on_memory_changed)
        self.mem_spinbox.setFixedWidth(80)
        self.mem_spinbox.setStyleSheet("background-color: #1e1e1e; border: 1px solid #3c3c3c; border-radius: 2px;")
        mem_layout.addWidget(self.mem_spinbox)
        
        layout.addLayout(mem_layout)
        
        layout.addStretch()
    
    def _on_cpu_enabled_changed(self, state: int):
        """Handle CPU limit enable/disable."""
        enabled = state == Qt.CheckState.Checked.value
        self.cpu_slider.setEnabled(enabled)
        if enabled:
            self.cpu_limit_changed.emit(self.cpu_slider.value())
        else:
            self.cpu_limit_changed.emit(0)
    
    def _on_mem_enabled_changed(self, state: int):
        """Handle memory limit enable/disable."""
        enabled = state == Qt.CheckState.Checked.value
        self.mem_slider.setEnabled(enabled)
        self.mem_spinbox.setEnabled(enabled)
        if enabled:
            self.memory_limit_changed.emit(self.mem_spinbox.value())
        else:
            self.memory_limit_changed.emit(0)
    
    def _on_cpu_changed(self, value: int):
        """Handle CPU slider change."""
        self.cpu_label.setText(f"{value}%")
        if self.cpu_enabled.isChecked():
            self.cpu_limit_changed.emit(value)
    
    def _on_memory_changed(self, value: int):
        """Handle memory spinbox change."""
        self.mem_slider.blockSignals(True)
        self.mem_slider.setValue(min(value, 4096))
        self.mem_slider.blockSignals(False)
        if self.mem_enabled.isChecked():
            self.memory_limit_changed.emit(value)
    
    def _on_mem_slider_changed(self, value: int):
        """Handle memory slider change."""
        self.mem_spinbox.blockSignals(True)
        self.mem_spinbox.setValue(value)
        self.mem_spinbox.blockSignals(False)
        if self.mem_enabled.isChecked():
            self.memory_limit_changed.emit(value)

    def get_cpu_limit(self) -> int:
        """Get current CPU limit."""
        return self.cpu_slider.value() if self.cpu_enabled.isChecked() else 0
        
    def get_memory_limit(self) -> int:
        """Get current memory limit in MB."""
        return self.mem_spinbox.value() if self.mem_enabled.isChecked() else 0


