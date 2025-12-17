"""
Window Monitor - Extended version with automation support
Captures complete window hierarchy, controls, and properties for UI automation
"""

import ctypes
from ctypes import wintypes
from typing import List, Dict, Optional, Set, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import json
import os
import threading
from pathlib import Path
from loguru import logger

# Windows API functions
user32 = ctypes.windll.user32
kernel32 = ctypes.windll.kernel32

# Callback type for EnumWindows
EnumWindowsProc = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)

# Window styles
WS_VISIBLE = 0x10000000
WS_DISABLED = 0x08000000
WS_POPUP = 0x80000000
WS_CHILD = 0x40000000
WS_MINIMIZE = 0x20000000
WS_MAXIMIZE = 0x01000000
WS_BORDER = 0x00800000
WS_CAPTION = 0x00C00000

# Extended window styles
WS_EX_TOPMOST = 0x00000008
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_APPWINDOW = 0x00040000
WS_EX_LAYERED = 0x00080000


class ControlType(Enum):
    """Common Windows control types based on class name."""
    BUTTON = "Button"
    EDIT = "Edit"
    STATIC = "Static"
    LISTBOX = "ListBox"
    COMBOBOX = "ComboBox"
    SCROLLBAR = "ScrollBar"
    TREEVIEW = "SysTreeView32"
    LISTVIEW = "SysListView32"
    TABCONTROL = "SysTabControl32"
    PROGRESSBAR = "msctls_progress32"
    STATUSBAR = "msctls_statusbar32"
    TOOLBAR = "ToolbarWindow32"
    TOOLTIP = "tooltips_class32"
    TRACKBAR = "msctls_trackbar32"
    UPDOWN = "msctls_updown32"
    RICHEDIT = "RichEdit20W"
    DATETIMEPICKER = "SysDateTimePick32"
    MONTHCALENDAR = "SysMonthCal32"
    DIALOG = "#32770"
    MENU = "#32768"
    UNKNOWN = "Unknown"
    
    @classmethod
    def from_class_name(cls, class_name: str) -> 'ControlType':
        """Get control type from Windows class name."""
        class_lower = class_name.lower()
        
        mappings = {
            'button': cls.BUTTON,
            'edit': cls.EDIT,
            'static': cls.STATIC,
            'listbox': cls.LISTBOX,
            'combobox': cls.COMBOBOX,
            'scrollbar': cls.SCROLLBAR,
            'systreeview32': cls.TREEVIEW,
            'syslistview32': cls.LISTVIEW,
            'systabcontrol32': cls.TABCONTROL,
            'msctls_progress32': cls.PROGRESSBAR,
            'msctls_statusbar32': cls.STATUSBAR,
            'toolbarwindow32': cls.TOOLBAR,
            'tooltips_class32': cls.TOOLTIP,
            'msctls_trackbar32': cls.TRACKBAR,
            'msctls_updown32': cls.UPDOWN,
            'richedit20w': cls.RICHEDIT,
            'richedit20a': cls.RICHEDIT,
            'richedit': cls.RICHEDIT,
            'sysdatetimepick32': cls.DATETIMEPICKER,
            'sysmonthcal32': cls.MONTHCALENDAR,
            '#32770': cls.DIALOG,
            '#32768': cls.MENU,
        }
        
        return mappings.get(class_lower, cls.UNKNOWN)


@dataclass
class WindowControl:
    """Information about a window control (child element)."""
    hwnd: int
    control_id: int
    title: str
    class_name: str
    control_type: ControlType
    rect: tuple  # (left, top, right, bottom)
    relative_rect: tuple  # Relative to parent window
    is_visible: bool
    is_enabled: bool
    has_focus: bool
    text_content: str = ""
    parent_hwnd: int = 0
    z_order: int = 0
    
    @property
    def center_point(self) -> tuple:
        """Get center point of control."""
        return (
            (self.rect[0] + self.rect[2]) // 2,
            (self.rect[1] + self.rect[3]) // 2
        )
    
    @property
    def automation_id(self) -> str:
        """Generate an automation-friendly identifier."""
        # Prefer control ID, then title, then class + hwnd
        if self.control_id > 0:
            return f"id_{self.control_id}"
        if self.title:
            safe_title = "".join(c if c.isalnum() else "_" for c in self.title[:30])
            return f"title_{safe_title}"
        return f"{self.class_name}_{self.hwnd}"
    
    def to_dict(self) -> Dict:
        return {
            "hwnd": self.hwnd,
            "control_id": self.control_id,
            "title": self.title,
            "class_name": self.class_name,
            "control_type": self.control_type.value,
            "rect": self.rect,
            "relative_rect": self.relative_rect,
            "center_point": self.center_point,
            "is_visible": self.is_visible,
            "is_enabled": self.is_enabled,
            "has_focus": self.has_focus,
            "text_content": self.text_content[:200] if self.text_content else "",
            "automation_id": self.automation_id,
            "z_order": self.z_order
        }


@dataclass
class WindowInfo:
    """Detailed information about a window."""
    hwnd: int
    title: str
    class_name: str
    is_visible: bool
    is_enabled: bool
    rect: tuple  # (left, top, right, bottom)
    process_id: int
    thread_id: int = 0
    parent_hwnd: int = 0
    owner_hwnd: int = 0
    is_popup: bool = False
    is_dialog: bool = False
    is_topmost: bool = False
    is_minimized: bool = False
    is_maximized: bool = False
    style: int = 0
    ex_style: int = 0
    controls: List[WindowControl] = field(default_factory=list)
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def width(self) -> int:
        return self.rect[2] - self.rect[0]
    
    @property
    def height(self) -> int:
        return self.rect[3] - self.rect[1]
    
    @property
    def window_type(self) -> str:
        """Determine window type."""
        if self.is_dialog:
            return "Dialog"
        if self.is_popup:
            return "Popup"
        if self.parent_hwnd == 0:
            return "MainWindow"
        return "ChildWindow"
    
    def get_control_by_id(self, control_id: int) -> Optional[WindowControl]:
        """Find control by ID."""
        for ctrl in self.controls:
            if ctrl.control_id == control_id:
                return ctrl
        return None
    
    def get_controls_by_type(self, control_type: ControlType) -> List[WindowControl]:
        """Get all controls of a specific type."""
        return [c for c in self.controls if c.control_type == control_type]
    
    def get_control_by_title(self, title: str, partial: bool = True) -> Optional[WindowControl]:
        """Find control by title/text."""
        title_lower = title.lower()
        for ctrl in self.controls:
            if partial:
                if title_lower in ctrl.title.lower():
                    return ctrl
            else:
                if ctrl.title.lower() == title_lower:
                    return ctrl
        return None
    
    def to_dict(self) -> Dict:
        return {
            "hwnd": self.hwnd,
            "title": self.title,
            "class_name": self.class_name,
            "window_type": self.window_type,
            "is_visible": self.is_visible,
            "is_enabled": self.is_enabled,
            "is_popup": self.is_popup,
            "is_dialog": self.is_dialog,
            "is_topmost": self.is_topmost,
            "is_minimized": self.is_minimized,
            "is_maximized": self.is_maximized,
            "rect": self.rect,
            "width": self.width,
            "height": self.height,
            "process_id": self.process_id,
            "thread_id": self.thread_id,
            "parent_hwnd": self.parent_hwnd,
            "owner_hwnd": self.owner_hwnd,
            "controls_count": len(self.controls),
            "controls": [c.to_dict() for c in self.controls],
            "timestamp": self.timestamp.isoformat()
        }
    
    def to_automation_script(self) -> str:
        """Generate automation script template."""
        lines = [
            f"# Window: {self.title}",
            f"# HWND: {self.hwnd}",
            f"# Type: {self.window_type}",
            "",
            "from spydermon.utils.window_monitor import WindowMonitor",
            "",
            f"# Find window by title",
            f'window = monitor.find_window_by_title("{self.title}")',
            "",
            f"# Available controls ({len(self.controls)} total):",
        ]
        
        for ctrl in self.controls:
            if ctrl.is_visible and ctrl.title:
                lines.append(f"# - {ctrl.control_type.value}: '{ctrl.title}' (ID: {ctrl.control_id})")
        
        return "\n".join(lines)


@dataclass
class WindowEvent:
    """Event when a window is opened, closed, or changed."""
    timestamp: datetime
    event_type: str  # OPENED, CLOSED, CHANGED, FOCUSED
    window_info: WindowInfo
    details: str = ""
    
    def to_dict(self) -> Dict:
        return {
            "timestamp": self.timestamp.isoformat(),
            "event_type": self.event_type,
            "window_title": self.window_info.title,
            "window_hwnd": self.window_info.hwnd,
            "window_type": self.window_info.window_type,
            "details": self.details
        }


class WindowMonitor:
    """
    Advanced window monitor for process automation.
    
    Tracks all windows and controls created by a process,
    logs events, and provides data for UI automation.
    
    Usage:
        monitor = WindowMonitor()
        monitor.start_monitoring(pid)
        
        # Get all windows
        windows = monitor.get_windows()
        
        # Find specific window
        dialog = monitor.find_window_by_title("Save As")
        
        # Get controls for automation
        for control in dialog.controls:
            print(f"{control.control_type}: {control.title}")
        
        # Export for automation
        monitor.export_log("windows_log.json")
    """
    
    def __init__(self, log_dir: str = None):
        self._pid: int = 0
        self._tracked_windows: Dict[int, WindowInfo] = {}
        self._window_history: List[WindowInfo] = []
        self._events: List[WindowEvent] = []
        self._callbacks: List[Callable[[WindowEvent], None]] = []
        self._lock = threading.Lock()
        self._focused_hwnd: int = 0
        
        # Log directory
        if log_dir:
            self._log_dir = Path(log_dir)
        else:
            self._log_dir = Path.home() / "Documents" / "Cage" / "window_logs"
        self._log_dir.mkdir(parents=True, exist_ok=True)
    
    def set_pid(self, pid: int):
        """Set the process ID to monitor."""
        self._pid = pid
        self.clear()
    
    def add_callback(self, callback: Callable[[WindowEvent], None]):
        """Add callback for window events."""
        self._callbacks.append(callback)
    
    def get_process_windows(self, pid: int = None, include_controls: bool = True) -> List[WindowInfo]:
        """
        Get all windows belonging to a process with full details.
        
        Args:
            pid: Process ID (uses stored PID if not provided)
            include_controls: Whether to enumerate child controls
            
        Returns:
            List of WindowInfo with complete hierarchy
        """
        pid = pid or self._pid
        if not pid:
            return []
        
        windows = []
        top_level_hwnds = []
        
        def enum_callback(hwnd, lparam):
            try:
                # Get window's process ID
                window_pid = wintypes.DWORD()
                thread_id = user32.GetWindowThreadProcessId(hwnd, ctypes.byref(window_pid))
                
                if window_pid.value == pid:
                    top_level_hwnds.append((hwnd, thread_id))
            except Exception:
                pass
            return True
        
        # Enumerate all top-level windows
        user32.EnumWindows(EnumWindowsProc(enum_callback), 0)
        
        # Get detailed info for each window
        for hwnd, thread_id in top_level_hwnds:
            window_info = self._get_window_info(hwnd, pid, thread_id, include_controls)
            if window_info:
                windows.append(window_info)
        
        return windows
    
    def _get_window_info(self, hwnd: int, pid: int, thread_id: int = 0, 
                         include_controls: bool = True) -> Optional[WindowInfo]:
        """Get detailed information about a window."""
        try:
            # Get window title
            length = user32.GetWindowTextLengthW(hwnd) + 1
            buffer = ctypes.create_unicode_buffer(length)
            user32.GetWindowTextW(hwnd, buffer, length)
            title = buffer.value
            
            # Get class name
            class_buffer = ctypes.create_unicode_buffer(256)
            user32.GetClassNameW(hwnd, class_buffer, 256)
            class_name = class_buffer.value
            
            # Get window styles
            style = user32.GetWindowLongW(hwnd, -16)  # GWL_STYLE
            ex_style = user32.GetWindowLongW(hwnd, -20)  # GWL_EXSTYLE
            
            # Get visibility and enabled state
            is_visible = bool(user32.IsWindowVisible(hwnd))
            is_enabled = bool(user32.IsWindowEnabled(hwnd))
            
            # Get window rectangle
            rect = wintypes.RECT()
            user32.GetWindowRect(hwnd, ctypes.byref(rect))
            
            # Get parent and owner
            parent_hwnd = user32.GetParent(hwnd)
            owner_hwnd = user32.GetWindow(hwnd, 4)  # GW_OWNER
            
            # Determine window type
            is_popup = bool(style & WS_POPUP)
            is_dialog = class_name == "#32770"
            is_topmost = bool(ex_style & WS_EX_TOPMOST)
            is_minimized = bool(style & WS_MINIMIZE)
            is_maximized = bool(style & WS_MAXIMIZE)
            
            window_info = WindowInfo(
                hwnd=hwnd,
                title=title,
                class_name=class_name,
                is_visible=is_visible,
                is_enabled=is_enabled,
                rect=(rect.left, rect.top, rect.right, rect.bottom),
                process_id=pid,
                thread_id=thread_id,
                parent_hwnd=parent_hwnd,
                owner_hwnd=owner_hwnd,
                is_popup=is_popup,
                is_dialog=is_dialog,
                is_topmost=is_topmost,
                is_minimized=is_minimized,
                is_maximized=is_maximized,
                style=style,
                ex_style=ex_style
            )
            
            # Get child controls
            if include_controls and is_visible:
                window_info.controls = self._get_window_controls(hwnd, rect)
            
            return window_info
            
        except Exception as e:
            logger.debug(f"Error getting window info: {e}")
            return None
    
    def _get_window_controls(self, parent_hwnd: int, parent_rect) -> List[WindowControl]:
        """Get all child controls of a window."""
        controls = []
        z_order = [0]  # Use list to allow modification in closure
        
        def enum_child_callback(hwnd, lparam):
            try:
                z_order[0] += 1
                
                # Get control title/text
                length = user32.GetWindowTextLengthW(hwnd) + 1
                buffer = ctypes.create_unicode_buffer(max(length, 256))
                user32.GetWindowTextW(hwnd, buffer, length)
                title = buffer.value
                
                # Get class name
                class_buffer = ctypes.create_unicode_buffer(256)
                user32.GetClassNameW(hwnd, class_buffer, 256)
                class_name = class_buffer.value
                
                # Get control ID
                control_id = user32.GetDlgCtrlID(hwnd)
                
                # Get rectangle
                rect = wintypes.RECT()
                user32.GetWindowRect(hwnd, ctypes.byref(rect))
                
                # Calculate relative position
                relative_rect = (
                    rect.left - parent_rect.left,
                    rect.top - parent_rect.top,
                    rect.right - parent_rect.left,
                    rect.bottom - parent_rect.top
                )
                
                # Get states
                is_visible = bool(user32.IsWindowVisible(hwnd))
                is_enabled = bool(user32.IsWindowEnabled(hwnd))
                has_focus = user32.GetFocus() == hwnd
                
                # Try to get text content (for edit controls)
                text_content = ""
                if class_name.lower() in ('edit', 'richedit20w', 'richedit20a'):
                    try:
                        text_len = user32.SendMessageW(hwnd, 0x000E, 0, 0)  # WM_GETTEXTLENGTH
                        if text_len > 0:
                            text_buffer = ctypes.create_unicode_buffer(text_len + 1)
                            user32.SendMessageW(hwnd, 0x000D, text_len + 1, text_buffer)  # WM_GETTEXT
                            text_content = text_buffer.value
                    except:
                        pass
                
                control = WindowControl(
                    hwnd=hwnd,
                    control_id=control_id,
                    title=title,
                    class_name=class_name,
                    control_type=ControlType.from_class_name(class_name),
                    rect=(rect.left, rect.top, rect.right, rect.bottom),
                    relative_rect=relative_rect,
                    is_visible=is_visible,
                    is_enabled=is_enabled,
                    has_focus=has_focus,
                    text_content=text_content,
                    parent_hwnd=parent_hwnd,
                    z_order=z_order[0]
                )
                controls.append(control)
                
            except Exception as e:
                logger.debug(f"Error getting control info: {e}")
            return True
        
        user32.EnumChildWindows(parent_hwnd, EnumWindowsProc(enum_child_callback), 0)
        
        return controls
    
    def update(self, pid: int = None) -> tuple:
        """
        Update tracked windows and return (new_windows, closed_windows, changed_windows).
        Also logs events and calls callbacks.
        """
        pid = pid or self._pid
        if not pid:
            return [], [], []
        
        with self._lock:
            current_windows = self.get_process_windows(pid)
            current_hwnds = {w.hwnd: w for w in current_windows}
            tracked_hwnds = set(self._tracked_windows.keys())
            
            new_windows = []
            closed_windows = []
            changed_windows = []
            
            # Find new windows
            for hwnd, window in current_hwnds.items():
                if hwnd not in tracked_hwnds:
                    new_windows.append(window)
                    self._add_event(WindowEvent(
                        timestamp=datetime.now(),
                        event_type="OPENED",
                        window_info=window,
                        details=f"New {window.window_type}: {window.title}"
                    ))
                    logger.info(f"🪟 Window opened: {window.title} ({window.window_type})")
            
            # Find closed windows
            for hwnd in tracked_hwnds:
                if hwnd not in current_hwnds:
                    closed_window = self._tracked_windows[hwnd]
                    closed_windows.append(closed_window)
                    self._add_event(WindowEvent(
                        timestamp=datetime.now(),
                        event_type="CLOSED",
                        window_info=closed_window,
                        details=f"Closed: {closed_window.title}"
                    ))
                    logger.info(f"❌ Window closed: {closed_window.title}")
            
            # Check for focus changes
            current_focus = user32.GetForegroundWindow()
            if current_focus != self._focused_hwnd and current_focus in current_hwnds:
                self._focused_hwnd = current_focus
                focused_window = current_hwnds[current_focus]
                self._add_event(WindowEvent(
                    timestamp=datetime.now(),
                    event_type="FOCUSED",
                    window_info=focused_window,
                    details=f"Focus: {focused_window.title}"
                ))
            
            # Update tracking
            self._tracked_windows = {w.hwnd: w for w in current_windows}
            for w in new_windows:
                self._window_history.append(w)
            
            return new_windows, closed_windows, changed_windows
    
    def _add_event(self, event: WindowEvent):
        """Add event and notify callbacks."""
        self._events.append(event)
        for callback in self._callbacks:
            try:
                callback(event)
            except Exception as e:
                logger.debug(f"Callback error: {e}")
    
    def find_window_by_title(self, title: str, partial: bool = True) -> Optional[WindowInfo]:
        """Find a window by title."""
        title_lower = title.lower()
        for window in self._tracked_windows.values():
            if partial:
                if title_lower in window.title.lower():
                    return window
            else:
                if window.title.lower() == title_lower:
                    return window
        return None
    
    def find_window_by_class(self, class_name: str) -> Optional[WindowInfo]:
        """Find a window by class name."""
        class_lower = class_name.lower()
        for window in self._tracked_windows.values():
            if class_lower in window.class_name.lower():
                return window
        return None
    
    def get_visible_windows(self) -> List[WindowInfo]:
        """Get only visible windows."""
        return [w for w in self._tracked_windows.values() if w.is_visible]
    
    def get_dialogs(self) -> List[WindowInfo]:
        """Get all dialog windows."""
        return [w for w in self._tracked_windows.values() if w.is_dialog]
    
    def get_popups(self) -> List[WindowInfo]:
        """Get all popup windows."""
        return [w for w in self._tracked_windows.values() if w.is_popup]
    
    def get_all_tracked(self) -> List[WindowInfo]:
        """Get all currently tracked windows."""
        return list(self._tracked_windows.values())
    
    def get_history(self) -> List[WindowInfo]:
        """Get history of all windows ever opened."""
        return self._window_history.copy()
    
    def get_events(self) -> List[WindowEvent]:
        """Get all window events."""
        return self._events.copy()
    
    def export_log(self, filename: str = None) -> str:
        """
        Export window log to JSON file.
        
        Returns the path to the exported file.
        """
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"windows_{self._pid}_{timestamp}.json"
        
        filepath = self._log_dir / filename
        
        data = {
            "process_id": self._pid,
            "export_time": datetime.now().isoformat(),
            "total_windows": len(self._window_history),
            "total_events": len(self._events),
            "windows": [w.to_dict() for w in self._window_history],
            "events": [e.to_dict() for e in self._events],
            "current_windows": [w.to_dict() for w in self._tracked_windows.values()]
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Window log exported to: {filepath}")
        return str(filepath)
    
    def export_automation_data(self, filename: str = None) -> str:
        """
        Export data optimized for UI automation.
        
        Returns the path to the exported file.
        """
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"automation_{self._pid}_{timestamp}.json"
        
        filepath = self._log_dir / filename
        
        # Build automation-friendly structure
        automation_data = {
            "process_id": self._pid,
            "export_time": datetime.now().isoformat(),
            "windows": []
        }
        
        for window in self._tracked_windows.values():
            if not window.is_visible:
                continue
            
            win_data = {
                "title": window.title,
                "hwnd": window.hwnd,
                "type": window.window_type,
                "class": window.class_name,
                "rect": {
                    "left": window.rect[0],
                    "top": window.rect[1],
                    "right": window.rect[2],
                    "bottom": window.rect[3],
                    "width": window.width,
                    "height": window.height
                },
                "controls": {}
            }
            
            # Group controls by type
            for ctrl in window.controls:
                if not ctrl.is_visible:
                    continue
                
                type_name = ctrl.control_type.value
                if type_name not in win_data["controls"]:
                    win_data["controls"][type_name] = []
                
                win_data["controls"][type_name].append({
                    "automation_id": ctrl.automation_id,
                    "title": ctrl.title,
                    "control_id": ctrl.control_id,
                    "hwnd": ctrl.hwnd,
                    "enabled": ctrl.is_enabled,
                    "center": ctrl.center_point,
                    "rect": ctrl.relative_rect
                })
            
            automation_data["windows"].append(win_data)
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(automation_data, f, indent=2, ensure_ascii=False)
        
        logger.info(f"Automation data exported to: {filepath}")
        return str(filepath)
    
    def print_window_tree(self) -> str:
        """Print a tree view of all windows and their controls."""
        lines = []
        lines.append("=" * 60)
        lines.append("WINDOW TREE")
        lines.append("=" * 60)
        
        for window in self._tracked_windows.values():
            if not window.is_visible:
                continue
            
            icon = "🪟" if window.window_type == "MainWindow" else "📦" if window.is_dialog else "💬"
            lines.append(f"\n{icon} [{window.window_type}] {window.title}")
            lines.append(f"   HWND: {window.hwnd} | Class: {window.class_name}")
            lines.append(f"   Size: {window.width}x{window.height} | Pos: ({window.rect[0]}, {window.rect[1]})")
            
            if window.controls:
                lines.append(f"   Controls ({len(window.controls)}):")
                for ctrl in window.controls[:20]:  # Limit to first 20
                    if ctrl.is_visible:
                        status = "✓" if ctrl.is_enabled else "○"
                        lines.append(f"      {status} {ctrl.control_type.value}: '{ctrl.title}' (ID:{ctrl.control_id})")
                
                if len(window.controls) > 20:
                    lines.append(f"      ... and {len(window.controls) - 20} more controls")
        
        result = "\n".join(lines)
        logger.info(result)
        return result
    
    def get_statistics(self) -> Dict:
        """Get monitoring statistics."""
        return {
            "process_id": self._pid,
            "current_windows": len(self._tracked_windows),
            "visible_windows": len(self.get_visible_windows()),
            "dialogs": len(self.get_dialogs()),
            "popups": len(self.get_popups()),
            "total_history": len(self._window_history),
            "total_events": len(self._events)
        }
    
    def clear(self):
        """Clear all tracking data."""
        with self._lock:
            self._tracked_windows.clear()
            self._window_history.clear()
            self._events.clear()
            self._focused_hwnd = 0


