"""
Timeline Viewer - Visual timeline of all events
Shows chronological view of process activities
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
    QTableWidget, QTableWidgetItem, QHeaderView, QFrame,
    QComboBox, QSplitter, QTextEdit
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont
from typing import List, Optional
from datetime import datetime

try:
    from spydermon.utils.timeline import EventTimeline, TimelineEvent, EventType
    HAS_TIMELINE = True
except ImportError:
    HAS_TIMELINE = False


class TimelineViewer(QWidget):
    """Visual timeline of all events during process monitoring."""
    
    event_selected = pyqtSignal(object)  # Emits TimelineEvent
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._timeline: Optional[EventTimeline] = None
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # Toolbar
        toolbar = QFrame()
        toolbar.setStyleSheet("""
            QFrame {
                background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1a1a2e, stop:1 #16213e);
                border-radius: 8px;
                padding: 4px;
            }
        """)
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(12, 8, 12, 8)
        
        # Title
        title = QLabel("📅 Event Timeline")
        title.setStyleSheet("color: #569cd6; font-size: 14px; font-weight: bold;")
        toolbar_layout.addWidget(title)
        
        toolbar_layout.addStretch()
        
        # Filter
        filter_label = QLabel("Filter:")
        filter_label.setStyleSheet("color: #808080;")
        toolbar_layout.addWidget(filter_label)
        
        self.filter_combo = QComboBox()
        self.filter_combo.addItems([
            "All Events", "File", "Registry", "Network", 
            "Process", "DLL", "API", "Suspicious Only"
        ])
        self.filter_combo.currentTextChanged.connect(self._apply_filter)
        self.filter_combo.setMinimumWidth(120)
        toolbar_layout.addWidget(self.filter_combo)
        
        toolbar_layout.addSpacing(12)
        
        # Stats
        self.stats_label = QLabel("Events: 0")
        self.stats_label.setStyleSheet("color: #4ec9b0;")
        toolbar_layout.addWidget(self.stats_label)
        
        toolbar_layout.addSpacing(12)
        
        # Clear button
        clear_btn = QPushButton("🗑 Clear")
        clear_btn.clicked.connect(self._clear)
        clear_btn.setStyleSheet("""
            QPushButton {
                background: transparent;
                border: 1px solid #3a3a5a;
                border-radius: 4px;
                color: #808080;
                padding: 4px 12px;
            }
            QPushButton:hover {
                border-color: #e94560;
                color: #e94560;
            }
        """)
        toolbar_layout.addWidget(clear_btn)
        
        layout.addWidget(toolbar)
        
        # Splitter for table and details
        splitter = QSplitter(Qt.Orientation.Vertical)
        
        # Events table
        self.table = QTableWidget()
        self.table.setColumnCount(5)
        self.table.setHorizontalHeaderLabels([
            "Time", "Type", "Category", "Description", "Source"
        ])
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.verticalHeader().setVisible(False)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e2e;
                border: 1px solid #2d2d3a;
                border-radius: 6px;
                gridline-color: #2d2d3a;
            }
            QTableWidget::item {
                padding: 6px;
                border-bottom: 1px solid #2d2d3a;
            }
            QTableWidget::item:selected {
                background-color: #264f78;
            }
            QHeaderView::section {
                background-color: #252536;
                color: #9cdcfe;
                padding: 8px;
                border: none;
                font-weight: bold;
            }
        """)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        splitter.addWidget(self.table)
        
        # Details panel
        details_frame = QFrame()
        details_frame.setStyleSheet("""
            QFrame {
                background-color: #0a0a14;
                border: 1px solid #1b3a4b;
                border-radius: 6px;
            }
        """)
        details_layout = QVBoxLayout(details_frame)
        details_layout.setContentsMargins(12, 8, 12, 8)
        
        details_title = QLabel("📋 Event Details")
        details_title.setStyleSheet("color: #569cd6; font-weight: bold;")
        details_layout.addWidget(details_title)
        
        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setStyleSheet("""
            QTextEdit {
                background-color: transparent;
                border: none;
                color: #d4d4d4;
                font-family: 'Cascadia Code', monospace;
                font-size: 11px;
            }
        """)
        self.details_text.setPlaceholderText("Select an event to view details...")
        details_layout.addWidget(self.details_text)
        
        splitter.addWidget(details_frame)
        splitter.setSizes([400, 150])
        
        layout.addWidget(splitter)
    
    def set_timeline(self, timeline: EventTimeline):
        """Set the timeline to display."""
        self._timeline = timeline
        timeline.add_callback(self._on_new_event)
    
    def refresh(self):
        """Refresh the timeline display."""
        if not self._timeline:
            return
        
        self._apply_filter(self.filter_combo.currentText())
    
    def _apply_filter(self, filter_text: str):
        """Apply filter to events."""
        if not self._timeline:
            return
        
        if filter_text == "All Events":
            events = self._timeline.get_events()
        elif filter_text == "Suspicious Only":
            events = self._timeline.get_suspicious_events()
        else:
            events = self._timeline.get_events(category=filter_text)
        
        self._populate_table(events)
    
    def _populate_table(self, events: List):
        """Populate table with events."""
        self.table.setRowCount(0)
        
        for event in events:
            row = self.table.rowCount()
            self.table.insertRow(row)
            
            # Time
            time_item = QTableWidgetItem(event.time_str)
            time_item.setData(Qt.ItemDataRole.UserRole, event)
            self.table.setItem(row, 0, time_item)
            
            # Type with icon
            type_item = QTableWidgetItem(f"{event.icon} {event.event_type.value}")
            if event.is_suspicious:
                type_item.setForeground(QColor("#e94560"))
            self.table.setItem(row, 1, type_item)
            
            # Category
            cat_item = QTableWidgetItem(event.category)
            cat_colors = {
                'File': '#4ec9b0',
                'Registry': '#dcdcaa',
                'Network': '#569cd6',
                'Process': '#c586c0',
                'DLL': '#ce9178',
                'API': '#9cdcfe',
            }
            cat_item.setForeground(QColor(cat_colors.get(event.category, '#d4d4d4')))
            self.table.setItem(row, 2, cat_item)
            
            # Description
            desc_item = QTableWidgetItem(event.description[:100])
            self.table.setItem(row, 3, desc_item)
            
            # Source
            src_item = QTableWidgetItem(event.source)
            src_item.setForeground(QColor("#6a6a8a"))
            self.table.setItem(row, 4, src_item)
        
        self.stats_label.setText(f"Events: {len(events)}")
        
        # Scroll to bottom
        if events:
            self.table.scrollToBottom()
    
    def _on_new_event(self, event):
        """Handle new event from timeline."""
        filter_text = self.filter_combo.currentText()
        
        # Check if event matches filter
        show = False
        if filter_text == "All Events":
            show = True
        elif filter_text == "Suspicious Only":
            show = event.is_suspicious
        else:
            show = event.category == filter_text
        
        if show:
            self.refresh()
    
    def _on_selection_changed(self):
        """Handle event selection."""
        items = self.table.selectedItems()
        if not items:
            return
        
        event = items[0].data(Qt.ItemDataRole.UserRole)
        if not event:
            return
        
        # Format details
        details = f"""
<b>Timestamp:</b> {event.timestamp.strftime('%Y-%m-%d %H:%M:%S.%f')[:-3]}<br>
<b>Type:</b> {event.event_type.value}<br>
<b>Category:</b> {event.category}<br>
<b>Source:</b> {event.source}<br>
<b>Suspicious:</b> {'⚠️ Yes' if event.is_suspicious else 'No'}<br>
<hr>
<b>Description:</b><br>
{event.description}<br>
"""
        
        if event.details:
            details += "<hr><b>Details:</b><br>"
            for key, value in event.details.items():
                details += f"<b>{key}:</b> {value}<br>"
        
        self.details_text.setHtml(details)
        self.event_selected.emit(event)
    
    def _clear(self):
        """Clear timeline."""
        if self._timeline:
            self._timeline.clear()
        self.table.setRowCount(0)
        self.details_text.clear()
        self.stats_label.setText("Events: 0")
    
    def add_event(self, event_type, category: str, description: str, 
                  is_suspicious: bool = False, **details):
        """Add event directly (convenience method)."""
        if self._timeline:
            self._timeline.add_event(
                event_type, category, description,
                is_suspicious=is_suspicious, details=details
            )


