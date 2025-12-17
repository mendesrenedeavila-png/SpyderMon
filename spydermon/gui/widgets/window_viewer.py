"""
Window Viewer Widget - Display and monitor windows created by a process
Provides data for UI automation and navigation
"""

from typing import Optional
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QHeaderView, QPushButton, QLabel, QGroupBox, QTextEdit, QSplitter,
    QTreeWidget, QTreeWidgetItem, QTabWidget, QComboBox, QCheckBox
)
from PyQt6.QtCore import Qt, pyqtSignal, QTimer
from PyQt6.QtGui import QFont, QColor, QBrush
from loguru import logger

try:
    from spydermon.utils.window_monitor import (
        WindowMonitor, WindowInfo, WindowEvent, ControlType
    )
    HAS_MONITOR = True
except ImportError:
    HAS_MONITOR = False


class WindowViewerWidget(QWidget):
    """
    Widget to display and monitor process windows.
    
    Features:
    - Real-time window tracking
    - Control hierarchy view
    - Event log
    - Export for automation
    """
    
    window_selected = pyqtSignal(int)  # Emits hwnd
    export_requested = pyqtSignal(str)  # Emits file path
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._monitor = WindowMonitor() if HAS_MONITOR else None
        self._pid: int = 0
        self._auto_refresh = True
        self._setup_ui()
        
        # Auto-refresh timer
        self._timer = QTimer()
        self._timer.timeout.connect(self._refresh)
        self._timer.setInterval(1000)  # 1 second
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        
        # Toolbar
        toolbar = QHBoxLayout()
        
        self.status_label = QLabel("Not monitoring")
        self.status_label.setStyleSheet("font-weight: bold;")
        toolbar.addWidget(self.status_label)
        
        toolbar.addStretch()
        
        # Auto-refresh checkbox
        self.auto_refresh_cb = QCheckBox("Auto Refresh (1s)")
        self.auto_refresh_cb.setChecked(True)
        self.auto_refresh_cb.toggled.connect(self._toggle_auto_refresh)
        toolbar.addWidget(self.auto_refresh_cb)
        
        refresh_btn = QPushButton("🔄 Refresh")
        refresh_btn.clicked.connect(self._refresh)
        toolbar.addWidget(refresh_btn)
        
        export_log_btn = QPushButton("📋 Export Log")
        export_log_btn.clicked.connect(self._export_log)
        toolbar.addWidget(export_log_btn)
        
        export_auto_btn = QPushButton("🤖 Export for Automation")
        export_auto_btn.clicked.connect(self._export_automation)
        toolbar.addWidget(export_auto_btn)
        
        layout.addLayout(toolbar)
        
        # Main splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Left panel - Window tree
        left_panel = QWidget()
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(0, 0, 5, 0)
        
        tree_group = QGroupBox("Windows Hierarchy")
        tree_layout = QVBoxLayout(tree_group)
        
        self.window_tree = QTreeWidget()
        self.window_tree.setHeaderLabels(["Window / Control", "Type", "HWND/ID"])
        self.window_tree.header().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.window_tree.setFont(QFont("Consolas", 9))
        self.window_tree.itemClicked.connect(self._on_tree_item_clicked)
        self.window_tree.setStyleSheet("""
            QTreeWidget {
                background-color: #1e1e1e;
                color: #d4d4d4;
            }
            QTreeWidget::item:selected {
                background-color: #264f78;
            }
        """)
        tree_layout.addWidget(self.window_tree)
        
        left_layout.addWidget(tree_group)
        splitter.addWidget(left_panel)
        
        # Right panel - Details and events
        right_panel = QWidget()
        right_layout = QVBoxLayout(right_panel)
        right_layout.setContentsMargins(5, 0, 0, 0)
        
        # Details tab widget
        right_tabs = QTabWidget()
        
        # Window details tab
        details_widget = QWidget()
        details_layout = QVBoxLayout(details_widget)
        
        self.details_text = QTextEdit()
        self.details_text.setReadOnly(True)
        self.details_text.setFont(QFont("Consolas", 9))
        self.details_text.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #d4d4d4;
            }
        """)
        details_layout.addWidget(self.details_text)
        
        right_tabs.addTab(details_widget, "📋 Details")
        
        # Events log tab
        events_widget = QWidget()
        events_layout = QVBoxLayout(events_widget)
        
        self.events_table = QTableWidget()
        self.events_table.setColumnCount(4)
        self.events_table.setHorizontalHeaderLabels(["Time", "Event", "Window", "Details"])
        self.events_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.events_table.setFont(QFont("Consolas", 9))
        self.events_table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: #d4d4d4;
            }
        """)
        events_layout.addWidget(self.events_table)
        
        right_tabs.addTab(events_widget, "📝 Events")
        
        # Controls list tab
        controls_widget = QWidget()
        controls_layout = QVBoxLayout(controls_widget)
        
        # Filter by type
        filter_layout = QHBoxLayout()
        filter_layout.addWidget(QLabel("Filter by type:"))
        self.type_filter = QComboBox()
        self.type_filter.addItem("All")
        for ct in ControlType:
            self.type_filter.addItem(ct.value)
        self.type_filter.currentTextChanged.connect(self._apply_filter)
        filter_layout.addWidget(self.type_filter)
        filter_layout.addStretch()
        controls_layout.addLayout(filter_layout)
        
        self.controls_table = QTableWidget()
        self.controls_table.setColumnCount(6)
        self.controls_table.setHorizontalHeaderLabels([
            "Type", "Title/Text", "ID", "Position", "Size", "Enabled"
        ])
        self.controls_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.controls_table.setFont(QFont("Consolas", 9))
        self.controls_table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        controls_layout.addWidget(self.controls_table)
        
        right_tabs.addTab(controls_widget, "🎛️ Controls")
        
        # Statistics tab
        stats_widget = QWidget()
        stats_layout = QVBoxLayout(stats_widget)
        
        self.stats_text = QTextEdit()
        self.stats_text.setReadOnly(True)
        self.stats_text.setFont(QFont("Consolas", 10))
        stats_layout.addWidget(self.stats_text)
        
        right_tabs.addTab(stats_widget, "📊 Statistics")
        
        right_layout.addWidget(right_tabs)
        splitter.addWidget(right_panel)
        
        splitter.setSizes([400, 600])
        layout.addWidget(splitter)
    
    def set_pid(self, pid: int):
        """Set the process ID to monitor."""
        self._pid = pid
        if self._monitor:
            self._monitor.set_pid(pid)
            self._monitor.add_callback(self._on_window_event)
        
        self.status_label.setText(f"Monitoring PID: {pid}")
        self._refresh()
        
        if self._auto_refresh:
            self._timer.start()
    
    def start_monitoring(self):
        """Start auto-refresh monitoring."""
        if self._pid and self._auto_refresh:
            self._timer.start()
    
    def stop_monitoring(self):
        """Stop auto-refresh monitoring."""
        self._timer.stop()
    
    def _toggle_auto_refresh(self, enabled: bool):
        """Toggle auto-refresh."""
        self._auto_refresh = enabled
        if enabled and self._pid:
            self._timer.start()
        else:
            self._timer.stop()
    
    def _refresh(self):
        """Refresh window data."""
        if not self._monitor or not self._pid:
            return
        
        # Update monitor
        new_windows, closed_windows, _ = self._monitor.update()
        
        # Refresh tree
        self._update_tree()
        
        # Update stats
        self._update_stats()
        
        # Update events table
        self._update_events()
        
        # Update status
        windows = self._monitor.get_visible_windows()
        self.status_label.setText(
            f"PID: {self._pid} | Windows: {len(windows)} | "
            f"Dialogs: {len(self._monitor.get_dialogs())}"
        )
    
    def _update_tree(self):
        """Update window tree."""
        self.window_tree.clear()
        
        if not self._monitor:
            return
        
        for window in self._monitor.get_all_tracked():
            if not window.is_visible:
                continue
            
            # Window icon
            if window.is_dialog:
                icon = "📦"
            elif window.is_popup:
                icon = "💬"
            else:
                icon = "🪟"
            
            # Create window item
            win_item = QTreeWidgetItem([
                f"{icon} {window.title or '(No Title)'}",
                window.window_type,
                f"0x{window.hwnd:X}"
            ])
            win_item.setData(0, Qt.ItemDataRole.UserRole, ("window", window))
            
            # Add controls as children
            for ctrl in window.controls:
                if not ctrl.is_visible:
                    continue
                
                status_icon = "✓" if ctrl.is_enabled else "○"
                ctrl_item = QTreeWidgetItem([
                    f"  {status_icon} {ctrl.title or ctrl.class_name}",
                    ctrl.control_type.value,
                    f"ID:{ctrl.control_id}"
                ])
                ctrl_item.setData(0, Qt.ItemDataRole.UserRole, ("control", ctrl, window))
                
                # Color by type
                type_colors = {
                    ControlType.BUTTON: QColor(0x4E, 0xC9, 0xB0),
                    ControlType.EDIT: QColor(0xDC, 0xDC, 0xAA),
                    ControlType.STATIC: QColor(0x80, 0x80, 0x80),
                    ControlType.COMBOBOX: QColor(0xC5, 0x86, 0xC0),
                    ControlType.LISTBOX: QColor(0x56, 0x9C, 0xD6),
                }
                color = type_colors.get(ctrl.control_type, QColor(0xD4, 0xD4, 0xD4))
                ctrl_item.setForeground(0, QBrush(color))
                
                win_item.addChild(ctrl_item)
            
            self.window_tree.addTopLevelItem(win_item)
        
        self.window_tree.expandAll()
    
    def _on_tree_item_clicked(self, item: QTreeWidgetItem, column: int):
        """Handle tree item click."""
        data = item.data(0, Qt.ItemDataRole.UserRole)
        if not data:
            return
        
        if data[0] == "window":
            window = data[1]
            self._show_window_details(window)
            self._show_window_controls(window)
            self.window_selected.emit(window.hwnd)
        elif data[0] == "control":
            ctrl = data[1]
            window = data[2]
            self._show_control_details(ctrl, window)
    
    def _show_window_details(self, window: WindowInfo):
        """Show window details."""
        lines = [
            f"═══════════════════════════════════════",
            f"WINDOW DETAILS",
            f"═══════════════════════════════════════",
            f"",
            f"Title:       {window.title}",
            f"HWND:        0x{window.hwnd:X} ({window.hwnd})",
            f"Class:       {window.class_name}",
            f"Type:        {window.window_type}",
            f"",
            f"─── State ───",
            f"Visible:     {window.is_visible}",
            f"Enabled:     {window.is_enabled}",
            f"Minimized:   {window.is_minimized}",
            f"Maximized:   {window.is_maximized}",
            f"Topmost:     {window.is_topmost}",
            f"",
            f"─── Geometry ───",
            f"Position:    ({window.rect[0]}, {window.rect[1]})",
            f"Size:        {window.width} x {window.height}",
            f"Right:       {window.rect[2]}",
            f"Bottom:      {window.rect[3]}",
            f"",
            f"─── Hierarchy ───",
            f"Process ID:  {window.process_id}",
            f"Thread ID:   {window.thread_id}",
            f"Parent:      0x{window.parent_hwnd:X}",
            f"Owner:       0x{window.owner_hwnd:X}",
            f"",
            f"─── Controls ───",
            f"Total:       {len(window.controls)}",
            f"Visible:     {len([c for c in window.controls if c.is_visible])}",
            f"Enabled:     {len([c for c in window.controls if c.is_enabled])}",
            f"",
            f"─── Control Types ───",
        ]
        
        # Count by type
        type_counts = {}
        for ctrl in window.controls:
            t = ctrl.control_type.value
            type_counts[t] = type_counts.get(t, 0) + 1
        
        for t, count in sorted(type_counts.items(), key=lambda x: -x[1]):
            lines.append(f"  {t}: {count}")
        
        self.details_text.setPlainText('\n'.join(lines))
    
    def _show_control_details(self, ctrl, window: WindowInfo):
        """Show control details."""
        lines = [
            f"═══════════════════════════════════════",
            f"CONTROL DETAILS",
            f"═══════════════════════════════════════",
            f"",
            f"Type:        {ctrl.control_type.value}",
            f"Title/Text:  {ctrl.title}",
            f"Class:       {ctrl.class_name}",
            f"Control ID:  {ctrl.control_id}",
            f"HWND:        0x{ctrl.hwnd:X}",
            f"",
            f"─── Automation ───",
            f"Auto ID:     {ctrl.automation_id}",
            f"Center:      {ctrl.center_point}",
            f"",
            f"─── State ───",
            f"Visible:     {ctrl.is_visible}",
            f"Enabled:     {ctrl.is_enabled}",
            f"Has Focus:   {ctrl.has_focus}",
            f"Z-Order:     {ctrl.z_order}",
            f"",
            f"─── Position (Relative to Window) ───",
            f"Left:        {ctrl.relative_rect[0]}",
            f"Top:         {ctrl.relative_rect[1]}",
            f"Right:       {ctrl.relative_rect[2]}",
            f"Bottom:      {ctrl.relative_rect[3]}",
            f"",
            f"─── Position (Screen) ───",
            f"Left:        {ctrl.rect[0]}",
            f"Top:         {ctrl.rect[1]}",
            f"Right:       {ctrl.rect[2]}",
            f"Bottom:      {ctrl.rect[3]}",
        ]
        
        if ctrl.text_content:
            lines.extend([
                f"",
                f"─── Text Content ───",
                ctrl.text_content[:500]
            ])
        
        # Automation code snippet
        lines.extend([
            f"",
            f"═══════════════════════════════════════",
            f"AUTOMATION SNIPPET",
            f"═══════════════════════════════════════",
            f"",
            f"# Click this control with pyautogui",
            f"import pyautogui",
            f"pyautogui.click({ctrl.center_point[0]}, {ctrl.center_point[1]})",
            f"",
            f"# Or with win32gui",
            f"import win32gui, win32con",
            f"win32gui.SendMessage(0x{ctrl.hwnd:X}, win32con.BM_CLICK, 0, 0)",
        ])
        
        self.details_text.setPlainText('\n'.join(lines))
    
    def _show_window_controls(self, window: WindowInfo):
        """Show controls in table."""
        self.controls_table.setRowCount(0)
        
        filter_type = self.type_filter.currentText()
        
        row = 0
        for ctrl in window.controls:
            if not ctrl.is_visible:
                continue
            
            if filter_type != "All" and ctrl.control_type.value != filter_type:
                continue
            
            self.controls_table.insertRow(row)
            
            self.controls_table.setItem(row, 0, QTableWidgetItem(ctrl.control_type.value))
            self.controls_table.setItem(row, 1, QTableWidgetItem(ctrl.title or ctrl.class_name))
            self.controls_table.setItem(row, 2, QTableWidgetItem(str(ctrl.control_id)))
            self.controls_table.setItem(row, 3, QTableWidgetItem(
                f"({ctrl.relative_rect[0]}, {ctrl.relative_rect[1]})"
            ))
            self.controls_table.setItem(row, 4, QTableWidgetItem(
                f"{ctrl.relative_rect[2] - ctrl.relative_rect[0]} x "
                f"{ctrl.relative_rect[3] - ctrl.relative_rect[1]}"
            ))
            
            enabled_item = QTableWidgetItem("Yes" if ctrl.is_enabled else "No")
            if not ctrl.is_enabled:
                enabled_item.setForeground(QBrush(QColor(0x80, 0x80, 0x80)))
            self.controls_table.setItem(row, 5, enabled_item)
            
            row += 1
    
    def _apply_filter(self, filter_type: str):
        """Apply control type filter."""
        # Re-show controls with filter
        item = self.window_tree.currentItem()
        if item:
            self._on_tree_item_clicked(item, 0)
    
    def _update_events(self):
        """Update events table."""
        events = self._monitor.get_events() if self._monitor else []
        
        self.events_table.setRowCount(len(events))
        
        for row, event in enumerate(reversed(events)):  # Newest first
            time_item = QTableWidgetItem(event.timestamp.strftime("%H:%M:%S.%f")[:-3])
            self.events_table.setItem(row, 0, time_item)
            
            event_item = QTableWidgetItem(event.event_type)
            if event.event_type == "OPENED":
                event_item.setForeground(QBrush(QColor(0x69, 0xDB, 0x7C)))
            elif event.event_type == "CLOSED":
                event_item.setForeground(QBrush(QColor(0xFF, 0x6B, 0x6B)))
            elif event.event_type == "FOCUSED":
                event_item.setForeground(QBrush(QColor(0x4E, 0xC9, 0xB0)))
            self.events_table.setItem(row, 1, event_item)
            
            self.events_table.setItem(row, 2, QTableWidgetItem(event.window_info.title))
            self.events_table.setItem(row, 3, QTableWidgetItem(event.details))
    
    def _update_stats(self):
        """Update statistics display."""
        if not self._monitor:
            return
        
        stats = self._monitor.get_statistics()
        
        lines = [
            "═══════════════════════════════════════",
            "MONITORING STATISTICS",
            "═══════════════════════════════════════",
            "",
            f"Process ID:      {stats['process_id']}",
            "",
            "─── Current State ───",
            f"Active Windows:  {stats['current_windows']}",
            f"Visible:         {stats['visible_windows']}",
            f"Dialogs:         {stats['dialogs']}",
            f"Popups:          {stats['popups']}",
            "",
            "─── History ───",
            f"Total Seen:      {stats['total_history']}",
            f"Events:          {stats['total_events']}",
        ]
        
        self.stats_text.setPlainText('\n'.join(lines))
    
    def _on_window_event(self, event: WindowEvent):
        """Handle window event callback."""
        # Update will be handled by timer
        pass
    
    def _export_log(self):
        """Export window log."""
        if self._monitor:
            path = self._monitor.export_log()
            logger.info(f"Log exported to: {path}")
            self.export_requested.emit(path)
    
    def _export_automation(self):
        """Export automation data."""
        if self._monitor:
            path = self._monitor.export_automation_data()
            logger.info(f"Automation data exported to: {path}")
            self.export_requested.emit(path)
    
    def get_monitor(self) -> Optional[WindowMonitor]:
        """Get the underlying window monitor."""
        return self._monitor


