"""
Handle Monitor - Track open handles (files, registry, mutexes, events)
Uses Windows API to enumerate handles owned by a process
"""

import ctypes
import ctypes.wintypes as wintypes
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import threading
from loguru import logger

# Windows constants
PROCESS_DUP_HANDLE = 0x0040
PROCESS_QUERY_INFORMATION = 0x0400
STATUS_INFO_LENGTH_MISMATCH = 0xC0000004
SystemHandleInformation = 16
ObjectNameInformation = 1
ObjectTypeInformation = 2


class HandleType(Enum):
    """Types of Windows handles."""
    FILE = "File"
    DIRECTORY = "Directory"
    KEY = "Registry Key"
    MUTANT = "Mutex"
    EVENT = "Event"
    SEMAPHORE = "Semaphore"
    SECTION = "Section/Memory Map"
    PROCESS = "Process"
    THREAD = "Thread"
    TOKEN = "Token"
    DESKTOP = "Desktop"
    WINDOWSTATION = "Window Station"
    TIMER = "Timer"
    IOCOMPLETION = "I/O Completion"
    PORT = "ALPC Port"
    UNKNOWN = "Unknown"


@dataclass
class HandleInfo:
    """Information about an open handle."""
    handle_value: int
    handle_type: HandleType
    name: str
    access_mask: int
    object_address: int
    granted_access: str = ""
    
    @property
    def is_file(self) -> bool:
        return self.handle_type == HandleType.FILE
    
    @property
    def is_registry(self) -> bool:
        return self.handle_type == HandleType.KEY
    
    @property
    def is_mutex(self) -> bool:
        return self.handle_type == HandleType.MUTANT
    
    @property
    def is_suspicious(self) -> bool:
        """Check if handle name suggests suspicious activity."""
        suspicious_patterns = [
            '\\Device\\RawIp', '\\Device\\Tcp', '\\Device\\Afd',
            '\\BaseNamedObjects\\', 'Run', 'CurrentVersion'
        ]
        return any(p.lower() in self.name.lower() for p in suspicious_patterns)


# Windows structures
class SYSTEM_HANDLE_TABLE_ENTRY_INFO(ctypes.Structure):
    _fields_ = [
        ("OwnerPid", wintypes.USHORT),
        ("CreatorBackTraceIndex", wintypes.USHORT),
        ("ObjectType", wintypes.BYTE),
        ("HandleFlags", wintypes.BYTE),
        ("HandleValue", wintypes.USHORT),
        ("Object", ctypes.c_void_p),
        ("GrantedAccess", wintypes.DWORD),
    ]


class SYSTEM_HANDLE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("NumberOfHandles", wintypes.ULONG),
        ("Handles", SYSTEM_HANDLE_TABLE_ENTRY_INFO * 1),
    ]


class OBJECT_NAME_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("Length", wintypes.USHORT),
        ("MaximumLength", wintypes.USHORT),
        ("Buffer", ctypes.c_wchar_p),
    ]


class HandleMonitor:
    """
    Monitor handles opened by a process.
    
    Tracks files, registry keys, mutexes, events, and other kernel objects.
    Uses NtQuerySystemInformation to enumerate handles.
    
    Usage:
        monitor = HandleMonitor(pid)
        handles = monitor.get_handles()
        files = monitor.get_file_handles()
        mutex = monitor.get_mutexes()
    """
    
    # Type name to enum mapping
    TYPE_MAP = {
        'File': HandleType.FILE,
        'Directory': HandleType.DIRECTORY,
        'Key': HandleType.KEY,
        'Mutant': HandleType.MUTANT,
        'Event': HandleType.EVENT,
        'Semaphore': HandleType.SEMAPHORE,
        'Section': HandleType.SECTION,
        'Process': HandleType.PROCESS,
        'Thread': HandleType.THREAD,
        'Token': HandleType.TOKEN,
        'Desktop': HandleType.DESKTOP,
        'WindowStation': HandleType.WINDOWSTATION,
        'Timer': HandleType.TIMER,
        'IoCompletion': HandleType.IOCOMPLETION,
        'ALPC Port': HandleType.PORT,
    }
    
    def __init__(self, pid: int = 0):
        self._pid = pid
        self._handles: List[HandleInfo] = []
        self._lock = threading.Lock()
        self._ntdll = ctypes.windll.ntdll
        self._kernel32 = ctypes.windll.kernel32
    
    def set_pid(self, pid: int):
        """Set the target process ID."""
        self._pid = pid
    
    def refresh(self) -> List[HandleInfo]:
        """Refresh handle list for the target process."""
        if not self._pid:
            return []
        
        handles = []
        
        try:
            # Query system handle information
            buffer_size = 0x10000
            while True:
                buffer = ctypes.create_string_buffer(buffer_size)
                status = self._ntdll.NtQuerySystemInformation(
                    SystemHandleInformation,
                    buffer,
                    buffer_size,
                    None
                )
                
                if status == STATUS_INFO_LENGTH_MISMATCH:
                    buffer_size *= 2
                    if buffer_size > 0x4000000:  # 64MB limit
                        break
                    continue
                elif status != 0:
                    break
                else:
                    break
            
            # Parse handle information
            handle_info = ctypes.cast(buffer, ctypes.POINTER(SYSTEM_HANDLE_INFORMATION)).contents
            
            # Get handle entry size and array
            entry_size = ctypes.sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO)
            entry_offset = SYSTEM_HANDLE_INFORMATION.Handles.offset
            
            for i in range(min(handle_info.NumberOfHandles, 50000)):  # Limit to 50K handles
                offset = entry_offset + (i * entry_size)
                entry = ctypes.cast(
                    ctypes.addressof(buffer) + offset,
                    ctypes.POINTER(SYSTEM_HANDLE_TABLE_ENTRY_INFO)
                ).contents
                
                if entry.OwnerPid != self._pid:
                    continue
                
                # Get handle name
                name = self._get_handle_name(entry.HandleValue)
                type_name = self._get_type_name(entry.ObjectType)
                
                handle = HandleInfo(
                    handle_value=entry.HandleValue,
                    handle_type=self.TYPE_MAP.get(type_name, HandleType.UNKNOWN),
                    name=name or f"Handle 0x{entry.HandleValue:X}",
                    access_mask=entry.GrantedAccess,
                    object_address=entry.Object or 0,
                    granted_access=f"0x{entry.GrantedAccess:08X}"
                )
                handles.append(handle)
            
        except Exception as e:
            logger.debug(f"Handle enumeration error: {e}")
        
        with self._lock:
            self._handles = handles
        
        return handles
    
    def _get_handle_name(self, handle_value: int) -> str:
        """Get the name of a handle object."""
        try:
            # Open process to duplicate handle
            process_handle = self._kernel32.OpenProcess(
                PROCESS_DUP_HANDLE | PROCESS_QUERY_INFORMATION,
                False,
                self._pid
            )
            
            if not process_handle:
                return ""
            
            # Duplicate handle to our process
            dup_handle = wintypes.HANDLE()
            success = self._kernel32.DuplicateHandle(
                process_handle,
                handle_value,
                self._kernel32.GetCurrentProcess(),
                ctypes.byref(dup_handle),
                0,
                False,
                0x2  # DUPLICATE_SAME_ACCESS
            )
            
            self._kernel32.CloseHandle(process_handle)
            
            if not success or not dup_handle:
                return ""
            
            # Query object name
            buffer_size = 1024
            buffer = ctypes.create_string_buffer(buffer_size)
            length = wintypes.ULONG()
            
            status = self._ntdll.NtQueryObject(
                dup_handle,
                ObjectNameInformation,
                buffer,
                buffer_size,
                ctypes.byref(length)
            )
            
            self._kernel32.CloseHandle(dup_handle)
            
            if status == 0:
                name_info = ctypes.cast(buffer, ctypes.POINTER(OBJECT_NAME_INFORMATION)).contents
                if name_info.Buffer:
                    return name_info.Buffer
            
        except Exception as e:
            pass
        
        return ""
    
    def _get_type_name(self, object_type: int) -> str:
        """Map object type ID to name."""
        # Common Windows type IDs (may vary by OS version)
        type_names = {
            5: 'Token',
            7: 'Process',
            8: 'Thread',
            12: 'Event',
            13: 'Semaphore',
            16: 'Mutant',
            17: 'Timer',
            21: 'Section',
            23: 'Key',
            28: 'File',
            29: 'ALPC Port',
            30: 'Desktop',
            32: 'IoCompletion',
            34: 'WindowStation',
            37: 'Directory',
        }
        return type_names.get(object_type, 'Unknown')
    
    def get_handles(self) -> List[HandleInfo]:
        """Get all handles."""
        with self._lock:
            return list(self._handles)
    
    def get_file_handles(self) -> List[HandleInfo]:
        """Get only file handles."""
        with self._lock:
            return [h for h in self._handles if h.is_file]
    
    def get_registry_handles(self) -> List[HandleInfo]:
        """Get only registry handles."""
        with self._lock:
            return [h for h in self._handles if h.is_registry]
    
    def get_mutexes(self) -> List[HandleInfo]:
        """Get only mutex handles."""
        with self._lock:
            return [h for h in self._handles if h.is_mutex]
    
    def get_by_type(self, handle_type: HandleType) -> List[HandleInfo]:
        """Get handles by type."""
        with self._lock:
            return [h for h in self._handles if h.handle_type == handle_type]
    
    def get_statistics(self) -> Dict[str, int]:
        """Get handle count by type."""
        stats = {}
        with self._lock:
            for h in self._handles:
                t = h.handle_type.value
                stats[t] = stats.get(t, 0) + 1
        return stats
    
    def get_suspicious(self) -> List[HandleInfo]:
        """Get suspicious handles."""
        with self._lock:
            return [h for h in self._handles if h.is_suspicious]


