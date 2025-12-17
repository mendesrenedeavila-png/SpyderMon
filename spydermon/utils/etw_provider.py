"""
ETW Provider - Event Tracing for Windows integration
Captures detailed Windows events for process monitoring
"""

import ctypes
from ctypes import wintypes
import os
from typing import List, Dict, Optional, Callable
from dataclasses import dataclass
from datetime import datetime
from loguru import logger


# Windows constants
WNODE_FLAG_TRACED_GUID = 0x00020000
EVENT_TRACE_CONTROL_STOP = 1
EVENT_TRACE_CONTROL_QUERY = 0
EVENT_TRACE_REAL_TIME_MODE = 0x00000100
PROCESS_TRACE_MODE_REAL_TIME = 0x00000100
PROCESS_TRACE_MODE_EVENT_RECORD = 0x10000000

# Known provider GUIDs
PROVIDERS = {
    "Process": "{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}",
    "FileIO": "{90cbdc39-4a3e-11d1-84f4-0000f80464e3}",
    "Registry": "{ae53722e-c863-11d2-8659-00c04fa321a1}",
    "Network": "{2ed6006e-4729-4609-b423-3ee7bcd678ef}",
    "DiskIO": "{3d6fa8d4-fe05-11d0-9dda-00c04fd7ba7c}",
    "Image": "{2cb15d1d-5fc1-11d2-abe1-00a0c911f518}"
}


@dataclass
class ETWEvent:
    """Represents a captured ETW event."""
    provider: str
    event_id: int
    timestamp: str
    process_id: int
    thread_id: int
    data: Dict
    
    def __str__(self):
        return f"[{self.timestamp}] {self.provider} ({self.event_id}): PID={self.process_id}"


class ETWProvider:
    """
    ETW Provider for capturing Windows events.
    
    Note: Full ETW requires admin privileges.
    This provides a simplified interface for common events.
    
    Usage:
        etw = ETWProvider()
        if etw.is_available():
            events = etw.get_process_events()
    """
    
    def __init__(self):
        self._advapi32 = None
        self._tdh = None
        self._available = False
        self._init_apis()
        
    def _init_apis(self):
        """Initialize Windows APIs."""
        try:
            self._advapi32 = ctypes.windll.advapi32
            # TDH is for parsing trace data
            try:
                self._tdh = ctypes.windll.tdh
            except:
                pass
            self._available = True
        except Exception as e:
            logger.warning(f"ETW not available: {e}")
            self._available = False
    
    def is_available(self) -> bool:
        """Check if ETW is available."""
        return self._available
    
    def get_process_events_mock(self, pid: int = None) -> List[ETWEvent]:
        """
        Get process-related events (mock implementation).
        
        For actual ETW tracing, admin privileges and more complex
        setup is required. This provides a mock interface.
        
        Args:
            pid: Optional PID to filter events
        
        Returns:
            List of ETWEvent objects
        """
        events = []
        
        # This would require admin and complex ETW session setup
        # For now, return mock data structure
        
        return events
    
    def get_available_providers(self) -> Dict[str, str]:
        """Get list of known provider names and GUIDs."""
        return PROVIDERS.copy()
    
    def query_process_creation(self, since_minutes: int = 5) -> List[Dict]:
        """
        Query recent process creation events from Windows Event Log.
        
        This uses standard Windows Event Log API which doesn't require
        the full ETW setup.
        
        Args:
            since_minutes: Minutes of history to query
        
        Returns:
            List of process creation events
        """
        events = []
        
        try:
            import win32evtlog
            import win32evtlogutil
            
            server = None  # Local machine
            logtype = "Security"
            
            hand = win32evtlog.OpenEventLog(server, logtype)
            flags = win32evtlog.EVENTLOG_BACKWARDS_READ | win32evtlog.EVENTLOG_SEQUENTIAL_READ
            
            while True:
                event_records = win32evtlog.ReadEventLog(hand, flags, 0)
                if not event_records:
                    break
                    
                for event in event_records:
                    # Event ID 4688 = Process Creation
                    if event.EventID == 4688:
                        events.append({
                            "event_id": event.EventID,
                            "time": event.TimeGenerated.isoformat(),
                            "source": event.SourceName,
                            "data": event.StringInserts
                        })
                        
                        if len(events) >= 100:  # Limit
                            break
                
                if len(events) >= 100:
                    break
            
            win32evtlog.CloseEventLog(hand)
            
        except ImportError:
            logger.warning("pywin32 not installed for full event log access")
        except Exception as e:
            logger.warning(f"Could not query event log: {e}")
        
        return events
    
    def get_provider_info(self, provider_name: str) -> Optional[Dict]:
        """Get information about a provider."""
        if provider_name in PROVIDERS:
            return {
                "name": provider_name,
                "guid": PROVIDERS[provider_name],
                "description": f"Windows {provider_name} provider"
            }
        return None


class SyscallTracer:
    """
    Basic syscall information gatherer.
    
    Full syscall tracing requires kernel-level access or debugging APIs.
    This provides a simplified view based on imports and behaviors.
    """
    
    # NTDLL syscall mappings (common ones)
    SYSCALLS = {
        "NtCreateProcess": {"number": 0x4D, "category": "process"},
        "NtCreateThread": {"number": 0x4E, "category": "thread"},
        "NtOpenProcess": {"number": 0x26, "category": "process"},
        "NtAllocateVirtualMemory": {"number": 0x18, "category": "memory"},
        "NtWriteVirtualMemory": {"number": 0x3A, "category": "memory"},
        "NtProtectVirtualMemory": {"number": 0x50, "category": "memory"},
        "NtReadVirtualMemory": {"number": 0x3F, "category": "memory"},
        "NtQueryInformationProcess": {"number": 0x19, "category": "process"},
        "NtCreateFile": {"number": 0x55, "category": "file"},
        "NtOpenFile": {"number": 0x33, "category": "file"},
        "NtReadFile": {"number": 0x06, "category": "file"},
        "NtWriteFile": {"number": 0x08, "category": "file"},
        "NtCreateKey": {"number": 0x1D, "category": "registry"},
        "NtOpenKey": {"number": 0x12, "category": "registry"},
        "NtSetValueKey": {"number": 0x60, "category": "registry"},
        "NtQueryValueKey": {"number": 0x17, "category": "registry"},
        "NtMapViewOfSection": {"number": 0x28, "category": "memory"},
        "NtUnmapViewOfSection": {"number": 0x2A, "category": "memory"},
        "NtCreateSection": {"number": 0x47, "category": "memory"},
        "NtOpenSection": {"number": 0x35, "category": "memory"},
        "NtDeviceIoControlFile": {"number": 0x04, "category": "io"},
        "NtClose": {"number": 0x0F, "category": "handle"},
        "NtDuplicateObject": {"number": 0x44, "category": "handle"},
        "NtTerminateProcess": {"number": 0x2C, "category": "process"},
        "NtTerminateThread": {"number": 0x53, "category": "thread"},
        "NtSuspendThread": {"number": 0xBC, "category": "thread"},
        "NtResumeThread": {"number": 0x52, "category": "thread"},
        "NtQueueApcThread": {"number": 0x45, "category": "thread"},
        "NtDelayExecution": {"number": 0x34, "category": "misc"},
    }
    
    # Suspicious syscall patterns
    SUSPICIOUS_PATTERNS = {
        "process_injection": [
            ["NtOpenProcess", "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtCreateThread"],
            ["NtOpenProcess", "NtAllocateVirtualMemory", "NtWriteVirtualMemory", "NtQueueApcThread"]
        ],
        "process_hollowing": [
            ["NtCreateProcess", "NtUnmapViewOfSection", "NtAllocateVirtualMemory", "NtWriteVirtualMemory"]
        ],
        "dll_injection": [
            ["NtOpenProcess", "NtAllocateVirtualMemory", "NtWriteVirtualMemory"]
        ],
        "section_mapping": [
            ["NtCreateSection", "NtMapViewOfSection"]
        ]
    }
    
    def __init__(self):
        pass
    
    def get_syscall_info(self, name: str) -> Optional[Dict]:
        """Get information about a syscall."""
        if name in self.SYSCALLS:
            info = self.SYSCALLS[name].copy()
            info["name"] = name
            return info
        return None
    
    def detect_syscall_patterns(self, imports: List[str]) -> List[Dict]:
        """
        Detect suspicious syscall patterns based on imports.
        
        Args:
            imports: List of imported function names
        
        Returns:
            List of detected patterns
        """
        detected = []
        import_set = set(imp.lower() for imp in imports)
        
        for pattern_name, patterns in self.SUSPICIOUS_PATTERNS.items():
            for pattern in patterns:
                matched = []
                for syscall in pattern:
                    if syscall.lower() in import_set or \
                       any(syscall.lower() in imp.lower() for imp in imports):
                        matched.append(syscall)
                
                # If most of pattern is matched
                if len(matched) >= len(pattern) - 1:
                    detected.append({
                        "pattern": pattern_name,
                        "matched_syscalls": matched,
                        "expected": pattern,
                        "match_ratio": len(matched) / len(pattern)
                    })
        
        return detected
    
    def categorize_syscalls(self, imports: List[str]) -> Dict[str, List[str]]:
        """
        Categorize imported syscalls by function.
        
        Args:
            imports: List of imported function names
        
        Returns:
            Dict mapping category to list of syscalls
        """
        categories = {}
        
        for imp in imports:
            for syscall, info in self.SYSCALLS.items():
                if syscall.lower() in imp.lower():
                    cat = info["category"]
                    if cat not in categories:
                        categories[cat] = []
                    categories[cat].append(syscall)
        
        return categories
    
    def get_all_syscalls(self) -> Dict[str, Dict]:
        """Get all known syscalls."""
        return self.SYSCALLS.copy()


