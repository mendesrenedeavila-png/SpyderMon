"""
Heap Analyzer - Track memory allocations and detect potential issues
Monitors heap operations for memory leak detection and buffer analysis
"""

import ctypes
import ctypes.wintypes as wintypes
from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import threading
from loguru import logger

# Windows constants
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
TH32CS_SNAPHEAPLIST = 0x00000001
TH32CS_SNAPMODULE = 0x00000008
HF32_DEFAULT = 1
HF32_SHARED = 2


class AllocationType(Enum):
    """Types of memory allocations."""
    HEAP = "Heap"
    VIRTUAL = "Virtual"
    MAPPED = "Memory Mapped"
    STACK = "Stack"


class MemoryProtection(Enum):
    """Memory protection constants."""
    EXECUTE = "Execute"
    EXECUTE_READ = "Execute + Read"
    EXECUTE_READWRITE = "Execute + Read/Write"  # Suspicious!
    EXECUTE_WRITECOPY = "Execute + Write Copy"
    NOACCESS = "No Access"
    READONLY = "Read Only"
    READWRITE = "Read/Write"
    WRITECOPY = "Write Copy"
    GUARD = "Guard"


@dataclass
class HeapBlock:
    """Information about a heap block."""
    address: int
    size: int
    flags: int
    heap_id: int
    is_free: bool = False
    
    @property
    def is_large(self) -> bool:
        """Check if this is a large allocation (>1MB)."""
        return self.size > 1024 * 1024


@dataclass
class HeapInfo:
    """Information about a process heap."""
    heap_id: int
    base_address: int
    block_count: int
    total_size: int
    free_size: int
    committed_size: int
    
    @property
    def fragmentation(self) -> float:
        """Calculate heap fragmentation percentage."""
        if self.total_size == 0:
            return 0.0
        return (self.free_size / self.total_size) * 100


@dataclass
class MemoryRegion:
    """Information about a memory region."""
    base_address: int
    region_size: int
    allocation_base: int
    allocation_protect: int
    state: int
    protect: int
    type: int
    
    @property
    def protection_name(self) -> str:
        """Get protection name."""
        protect_map = {
            0x01: "No Access",
            0x02: "Read Only",
            0x04: "Read/Write",
            0x08: "Write Copy",
            0x10: "Execute",
            0x20: "Execute + Read",
            0x40: "Execute + Read/Write",
            0x80: "Execute + Write Copy",
        }
        base_protect = self.protect & 0xFF
        return protect_map.get(base_protect, f"Unknown (0x{self.protect:X})")
    
    @property
    def is_executable(self) -> bool:
        """Check if region is executable."""
        return (self.protect & 0xF0) != 0
    
    @property
    def is_writable(self) -> bool:
        """Check if region is writable."""
        return (self.protect & 0x04) or (self.protect & 0x40)
    
    @property
    def is_suspicious(self) -> bool:
        """Check if region has suspicious RWX protection."""
        return self.is_executable and self.is_writable


# Windows structures
class HEAPENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("hHandle", wintypes.HANDLE),
        ("dwAddress", ctypes.POINTER(ctypes.c_ulong)),
        ("dwBlockSize", wintypes.DWORD),
        ("dwFlags", wintypes.DWORD),
        ("dwLockCount", wintypes.DWORD),
        ("dwReserved", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32HeapID", ctypes.POINTER(ctypes.c_ulong)),
    ]


class HEAPLIST32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32HeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("dwFlags", wintypes.DWORD),
    ]


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


class HeapAnalyzer:
    """
    Analyze process memory and heap allocations.
    
    Tracks memory regions, heap blocks, and detects suspicious patterns
    like RWX memory regions (potential code injection).
    
    Usage:
        analyzer = HeapAnalyzer(pid)
        regions = analyzer.get_memory_regions()
        suspicious = analyzer.get_rwx_regions()
        stats = analyzer.get_statistics()
    """
    
    # Memory state constants
    MEM_COMMIT = 0x1000
    MEM_RESERVE = 0x2000
    MEM_FREE = 0x10000
    
    # Memory type constants
    MEM_IMAGE = 0x1000000
    MEM_MAPPED = 0x40000
    MEM_PRIVATE = 0x20000
    
    def __init__(self, pid: int = 0):
        self._pid = pid
        self._regions: List[MemoryRegion] = []
        self._heaps: List[HeapInfo] = []
        self._lock = threading.Lock()
        self._kernel32 = ctypes.windll.kernel32
    
    def set_pid(self, pid: int):
        """Set target process ID."""
        self._pid = pid
    
    def refresh_memory_map(self) -> List[MemoryRegion]:
        """Scan and refresh memory regions."""
        if not self._pid:
            return []
        
        regions = []
        
        try:
            # Open process
            handle = self._kernel32.OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                False,
                self._pid
            )
            
            if not handle:
                return []
            
            # Enumerate memory regions
            address = 0
            mbi = MEMORY_BASIC_INFORMATION()
            mbi_size = ctypes.sizeof(mbi)
            
            while True:
                result = self._kernel32.VirtualQueryEx(
                    handle,
                    ctypes.c_void_p(address),
                    ctypes.byref(mbi),
                    mbi_size
                )
                
                if not result:
                    break
                
                # Only include committed regions
                if mbi.State == self.MEM_COMMIT:
                    region = MemoryRegion(
                        base_address=mbi.BaseAddress or 0,
                        region_size=mbi.RegionSize or 0,
                        allocation_base=mbi.AllocationBase or 0,
                        allocation_protect=mbi.AllocationProtect,
                        state=mbi.State,
                        protect=mbi.Protect,
                        type=mbi.Type
                    )
                    regions.append(region)
                
                # Move to next region
                address = (mbi.BaseAddress or 0) + (mbi.RegionSize or 0x1000)
                if address >= 0x7FFFFFFFFFFF:  # 64-bit user space limit
                    break
            
            self._kernel32.CloseHandle(handle)
            
        except Exception as e:
            logger.debug(f"Memory scan error: {e}")
        
        with self._lock:
            self._regions = regions
        
        return regions
    
    def get_memory_regions(self) -> List[MemoryRegion]:
        """Get all memory regions."""
        with self._lock:
            return list(self._regions)
    
    def get_rwx_regions(self) -> List[MemoryRegion]:
        """Get regions with Read-Write-Execute protection (suspicious)."""
        with self._lock:
            return [r for r in self._regions if r.is_suspicious]
    
    def get_executable_regions(self) -> List[MemoryRegion]:
        """Get all executable regions."""
        with self._lock:
            return [r for r in self._regions if r.is_executable]
    
    def get_statistics(self) -> Dict[str, any]:
        """Get memory statistics."""
        with self._lock:
            total_committed = sum(r.region_size for r in self._regions)
            total_executable = sum(r.region_size for r in self._regions if r.is_executable)
            total_private = sum(r.region_size for r in self._regions if r.type == self.MEM_PRIVATE)
            total_mapped = sum(r.region_size for r in self._regions if r.type == self.MEM_MAPPED)
            total_image = sum(r.region_size for r in self._regions if r.type == self.MEM_IMAGE)
            rwx_count = len([r for r in self._regions if r.is_suspicious])
            
            return {
                'total_regions': len(self._regions),
                'total_committed': total_committed,
                'total_committed_mb': total_committed / (1024 * 1024),
                'total_executable': total_executable,
                'total_private': total_private,
                'total_mapped': total_mapped,
                'total_image': total_image,
                'rwx_regions': rwx_count,
                'potential_injection': rwx_count > 0
            }
    
    def get_largest_regions(self, count: int = 10) -> List[MemoryRegion]:
        """Get the largest memory regions."""
        with self._lock:
            return sorted(self._regions, key=lambda r: r.region_size, reverse=True)[:count]
    
    def detect_anomalies(self) -> List[str]:
        """Detect memory anomalies."""
        anomalies = []
        
        with self._lock:
            # Check for RWX regions
            rwx = [r for r in self._regions if r.is_suspicious]
            if rwx:
                anomalies.append(f"Found {len(rwx)} RWX memory regions (potential code injection)")
            
            # Check for large private allocations
            large_private = [r for r in self._regions 
                           if r.type == self.MEM_PRIVATE and r.region_size > 50 * 1024 * 1024]
            if large_private:
                total = sum(r.region_size for r in large_private) / (1024 * 1024)
                anomalies.append(f"Large private allocations: {total:.1f} MB")
            
            # Check for executable private memory
            exec_private = [r for r in self._regions 
                          if r.type == self.MEM_PRIVATE and r.is_executable]
            if exec_private:
                anomalies.append(f"Found {len(exec_private)} executable private regions")
        
        return anomalies
    
    def format_size(self, size: int) -> str:
        """Format size in human-readable format."""
        if size >= 1024 * 1024 * 1024:
            return f"{size / (1024 * 1024 * 1024):.1f} GB"
        elif size >= 1024 * 1024:
            return f"{size / (1024 * 1024):.1f} MB"
        elif size >= 1024:
            return f"{size / 1024:.1f} KB"
        return f"{size} B"


