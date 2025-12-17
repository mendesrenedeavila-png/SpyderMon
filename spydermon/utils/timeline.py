"""
Event Timeline - Aggregate all events chronologically
Provides unified view of all process activities
"""

from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import threading
from loguru import logger


class EventType(Enum):
    """Types of events in the timeline."""
    PROCESS_START = "Process Start"
    PROCESS_STOP = "Process Stop"
    FILE_ACCESS = "File Access"
    FILE_CREATE = "File Create"
    FILE_DELETE = "File Delete"
    REGISTRY_READ = "Registry Read"
    REGISTRY_WRITE = "Registry Write"
    NETWORK_CONNECT = "Network Connect"
    NETWORK_SEND = "Network Send"
    NETWORK_RECV = "Network Receive"
    DLL_LOAD = "DLL Load"
    DLL_UNLOAD = "DLL Unload"
    MEMORY_ALLOC = "Memory Allocate"
    PROCESS_CREATE = "Child Process"
    API_CALL = "API Call"
    SUSPICIOUS = "Suspicious Activity"


@dataclass
class TimelineEvent:
    """Single event in the timeline."""
    timestamp: datetime
    event_type: EventType
    category: str  # File, Registry, Network, Process, Memory, API
    description: str
    details: Dict[str, Any] = field(default_factory=dict)
    is_suspicious: bool = False
    source: str = ""  # Which module generated this event
    
    @property
    def time_str(self) -> str:
        """Get formatted time string."""
        return self.timestamp.strftime("%H:%M:%S.%f")[:-3]
    
    @property
    def icon(self) -> str:
        """Get icon for event type."""
        icons = {
            EventType.PROCESS_START: "🚀",
            EventType.PROCESS_STOP: "🛑",
            EventType.FILE_ACCESS: "📄",
            EventType.FILE_CREATE: "📝",
            EventType.FILE_DELETE: "🗑️",
            EventType.REGISTRY_READ: "🔑",
            EventType.REGISTRY_WRITE: "🔒",
            EventType.NETWORK_CONNECT: "🌐",
            EventType.NETWORK_SEND: "📤",
            EventType.NETWORK_RECV: "📥",
            EventType.DLL_LOAD: "📦",
            EventType.DLL_UNLOAD: "📭",
            EventType.MEMORY_ALLOC: "💾",
            EventType.PROCESS_CREATE: "👶",
            EventType.API_CALL: "⚙️",
            EventType.SUSPICIOUS: "⚠️",
        }
        return icons.get(self.event_type, "•")


class EventTimeline:
    """
    Aggregate events from all monitoring modules into a unified timeline.
    
    Collects events from:
    - File access monitor
    - Registry monitor
    - Network monitor
    - DLL analyzer
    - API hooker
    - Child process tracker
    - Memory analyzer
    
    Usage:
        timeline = EventTimeline()
        timeline.add_event(EventType.FILE_ACCESS, "File", "Opened config.txt")
        events = timeline.get_events(last_n=100)
        suspicious = timeline.get_suspicious_events()
    """
    
    MAX_EVENTS = 10000  # Maximum events to keep
    
    def __init__(self):
        self._events: List[TimelineEvent] = []
        self._lock = threading.Lock()
        self._start_time: Optional[datetime] = None
        self._callbacks: List[callable] = []
    
    def start(self):
        """Mark the start of monitoring."""
        self._start_time = datetime.now()
        self.add_event(
            EventType.PROCESS_START,
            "Process",
            "Monitoring started",
            source="Timeline"
        )
    
    def stop(self):
        """Mark the end of monitoring."""
        self.add_event(
            EventType.PROCESS_STOP,
            "Process",
            "Monitoring stopped",
            source="Timeline"
        )
    
    def add_callback(self, callback: callable):
        """Add callback for new events."""
        self._callbacks.append(callback)
    
    def add_event(self, event_type: EventType, category: str, description: str,
                  details: Dict[str, Any] = None, is_suspicious: bool = False,
                  source: str = "", timestamp: datetime = None) -> TimelineEvent:
        """Add an event to the timeline."""
        event = TimelineEvent(
            timestamp=timestamp or datetime.now(),
            event_type=event_type,
            category=category,
            description=description,
            details=details or {},
            is_suspicious=is_suspicious,
            source=source
        )
        
        with self._lock:
            self._events.append(event)
            
            # Trim if too many events
            if len(self._events) > self.MAX_EVENTS:
                self._events = self._events[-self.MAX_EVENTS:]
        
        # Notify callbacks
        for callback in self._callbacks:
            try:
                callback(event)
            except:
                pass
        
        return event
    
    # Convenience methods for adding specific event types
    def add_file_event(self, action: str, path: str, **details):
        """Add a file-related event."""
        event_type = {
            'read': EventType.FILE_ACCESS,
            'write': EventType.FILE_CREATE,
            'delete': EventType.FILE_DELETE,
            'open': EventType.FILE_ACCESS,
        }.get(action.lower(), EventType.FILE_ACCESS)
        
        return self.add_event(
            event_type, "File",
            f"{action}: {path}",
            details=details,
            source="FileMonitor"
        )
    
    def add_registry_event(self, action: str, key: str, value: str = "", **details):
        """Add a registry-related event."""
        event_type = EventType.REGISTRY_WRITE if 'write' in action.lower() or 'set' in action.lower() else EventType.REGISTRY_READ
        return self.add_event(
            event_type, "Registry",
            f"{action}: {key}" + (f" = {value}" if value else ""),
            details=details,
            source="RegistryMonitor"
        )
    
    def add_network_event(self, action: str, remote: str, port: int = 0, **details):
        """Add a network-related event."""
        event_type = {
            'connect': EventType.NETWORK_CONNECT,
            'send': EventType.NETWORK_SEND,
            'recv': EventType.NETWORK_RECV,
            'receive': EventType.NETWORK_RECV,
        }.get(action.lower(), EventType.NETWORK_CONNECT)
        
        return self.add_event(
            event_type, "Network",
            f"{action}: {remote}:{port}",
            details=details,
            source="NetworkMonitor"
        )
    
    def add_dll_event(self, action: str, dll_name: str, path: str = "", **details):
        """Add a DLL-related event."""
        event_type = EventType.DLL_LOAD if 'load' in action.lower() else EventType.DLL_UNLOAD
        return self.add_event(
            event_type, "DLL",
            f"{action}: {dll_name}",
            details={'path': path, **details},
            source="DLLAnalyzer"
        )
    
    def add_process_event(self, action: str, pid: int, name: str, **details):
        """Add a process-related event."""
        return self.add_event(
            EventType.PROCESS_CREATE, "Process",
            f"{action}: {name} (PID {pid})",
            details=details,
            source="ChildTracker"
        )
    
    def add_api_event(self, function: str, module: str, args: List[str] = None, **details):
        """Add an API call event."""
        is_suspicious = function in [
            'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread',
            'IsDebuggerPresent', 'SetWindowsHookEx'
        ]
        return self.add_event(
            EventType.SUSPICIOUS if is_suspicious else EventType.API_CALL,
            "API",
            f"{module}!{function}",
            details={'arguments': args or [], **details},
            is_suspicious=is_suspicious,
            source="APIHooker"
        )
    
    def get_events(self, last_n: int = None, 
                   category: str = None,
                   event_type: EventType = None) -> List[TimelineEvent]:
        """Get events from timeline, optionally filtered."""
        with self._lock:
            events = list(self._events)
        
        if category:
            events = [e for e in events if e.category.lower() == category.lower()]
        
        if event_type:
            events = [e for e in events if e.event_type == event_type]
        
        if last_n:
            events = events[-last_n:]
        
        return events
    
    def get_suspicious_events(self) -> List[TimelineEvent]:
        """Get only suspicious events."""
        with self._lock:
            return [e for e in self._events if e.is_suspicious]
    
    def get_events_by_time(self, start: datetime, end: datetime = None) -> List[TimelineEvent]:
        """Get events within a time range."""
        end = end or datetime.now()
        with self._lock:
            return [e for e in self._events if start <= e.timestamp <= end]
    
    def get_statistics(self) -> Dict[str, int]:
        """Get event count by category."""
        stats = {}
        with self._lock:
            for event in self._events:
                cat = event.category
                stats[cat] = stats.get(cat, 0) + 1
        return stats
    
    def get_category_timeline(self) -> Dict[str, List[TimelineEvent]]:
        """Get events grouped by category."""
        result = {}
        with self._lock:
            for event in self._events:
                if event.category not in result:
                    result[event.category] = []
                result[event.category].append(event)
        return result
    
    def get_duration(self) -> Optional[float]:
        """Get monitoring duration in seconds."""
        if not self._start_time:
            return None
        return (datetime.now() - self._start_time).total_seconds()
    
    def clear(self):
        """Clear all events."""
        with self._lock:
            self._events.clear()
        self._start_time = None
    
    def export(self) -> List[Dict]:
        """Export timeline as list of dictionaries."""
        with self._lock:
            return [
                {
                    'timestamp': e.timestamp.isoformat(),
                    'type': e.event_type.value,
                    'category': e.category,
                    'description': e.description,
                    'details': e.details,
                    'suspicious': e.is_suspicious,
                    'source': e.source
                }
                for e in self._events
            ]


