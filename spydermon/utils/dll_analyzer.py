"""
DLL Analyzer - Track loaded DLLs and detect DLL injection
Monitors module loading for suspicious activity
"""

import ctypes
import ctypes.wintypes as wintypes
import os
import hashlib
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field
from datetime import datetime
import threading
from loguru import logger

try:
    import psutil
    HAS_PSUTIL = True
except ImportError:
    HAS_PSUTIL = False

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


@dataclass
class DLLInfo:
    """Information about a loaded DLL."""
    name: str
    path: str
    base_address: int
    size: int
    entry_point: int = 0
    hash_md5: str = ""
    hash_sha256: str = ""
    is_signed: bool = False
    company: str = ""
    description: str = ""
    version: str = ""
    load_time: Optional[datetime] = None
    
    @property
    def is_system_dll(self) -> bool:
        """Check if DLL is from Windows system directory."""
        system_paths = [
            'c:\\windows\\system32',
            'c:\\windows\\syswow64',
            'c:\\windows\\winsxs',
        ]
        return any(self.path.lower().startswith(p) for p in system_paths)
    
    @property
    def is_temp_dll(self) -> bool:
        """Check if DLL is loaded from temp directory (suspicious)."""
        temp_paths = ['\\temp\\', '\\tmp\\', '\\appdata\\local\\temp\\']
        return any(p in self.path.lower() for p in temp_paths)
    
    @property
    def is_suspicious(self) -> bool:
        """Check if DLL loading is suspicious."""
        # DLLs from temp or unusual location
        if self.is_temp_dll:
            return True
        # Unsigned non-system DLLs
        if not self.is_system_dll and not self.is_signed:
            return True
        return False


@dataclass
class DLLLoadEvent:
    """DLL load/unload event."""
    timestamp: datetime
    dll_name: str
    dll_path: str
    event_type: str  # LOAD or UNLOAD
    base_address: int = 0


class DLLAnalyzer:
    """
    Analyze loaded DLLs and detect DLL injection.
    
    Tracks all modules loaded by a process and identifies suspicious
    patterns like DLLs from temp directories or unsigned modules.
    
    Usage:
        analyzer = DLLAnalyzer(pid)
        dlls = analyzer.get_dlls()
        suspicious = analyzer.get_suspicious_dlls()
        new_dlls = analyzer.detect_new_dlls()
    """
    
    def __init__(self, pid: int = 0):
        self._pid = pid
        self._dlls: Dict[str, DLLInfo] = {}
        self._baseline: Set[str] = set()
        self._events: List[DLLLoadEvent] = []
        self._lock = threading.Lock()
    
    def set_pid(self, pid: int):
        """Set target process ID."""
        self._pid = pid
        self._baseline.clear()
        self._dlls.clear()
    
    def refresh(self) -> List[DLLInfo]:
        """Refresh DLL list for the target process."""
        if not self._pid or not HAS_PSUTIL:
            return []
        
        current_dlls = {}
        
        try:
            proc = psutil.Process(self._pid)
            
            for module in proc.memory_maps():
                # Filter to DLLs only
                path = module.path
                if not path.lower().endswith(('.dll', '.exe', '.sys', '.ocx')):
                    continue
                
                name = os.path.basename(path)
                
                if name.lower() in current_dlls:
                    continue
                
                # Get additional info
                dll = DLLInfo(
                    name=name,
                    path=path,
                    base_address=0,  # Will be filled below
                    size=module.rss if hasattr(module, 'rss') else 0
                )
                
                # Try to get more info from PE headers
                if HAS_PEFILE and os.path.exists(path):
                    try:
                        self._enrich_dll_info(dll)
                    except:
                        pass
                
                current_dlls[name.lower()] = dll
            
        except Exception as e:
            logger.debug(f"DLL enumeration error: {e}")
        
        # Detect new DLLs
        with self._lock:
            for name, dll in current_dlls.items():
                if name not in self._dlls:
                    event = DLLLoadEvent(
                        timestamp=datetime.now(),
                        dll_name=dll.name,
                        dll_path=dll.path,
                        event_type="LOAD",
                        base_address=dll.base_address
                    )
                    self._events.append(event)
                    logger.info(f"DLL loaded: {dll.name}")
            
            # Detect unloaded DLLs
            for name in self._dlls:
                if name not in current_dlls:
                    old_dll = self._dlls[name]
                    event = DLLLoadEvent(
                        timestamp=datetime.now(),
                        dll_name=old_dll.name,
                        dll_path=old_dll.path,
                        event_type="UNLOAD"
                    )
                    self._events.append(event)
                    logger.info(f"DLL unloaded: {old_dll.name}")
            
            self._dlls = current_dlls
        
        return list(current_dlls.values())
    
    def _enrich_dll_info(self, dll: DLLInfo):
        """Enrich DLL info from PE headers."""
        try:
            pe = pefile.PE(dll.path, fast_load=True)
            
            # Entry point
            dll.entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
            dll.base_address = pe.OPTIONAL_HEADER.ImageBase
            dll.size = pe.OPTIONAL_HEADER.SizeOfImage
            
            # Compute hash
            with open(dll.path, 'rb') as f:
                data = f.read()
                dll.hash_md5 = hashlib.md5(data).hexdigest()
                dll.hash_sha256 = hashlib.sha256(data).hexdigest()
            
            # Version info
            pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']])
            
            if hasattr(pe, 'VS_VERSIONINFO'):
                for entry in pe.VS_VERSIONINFO:
                    if hasattr(entry, 'StringTable'):
                        for st in entry.StringTable:
                            for key, value in st.entries.items():
                                key_str = key.decode('utf-8', errors='ignore')
                                val_str = value.decode('utf-8', errors='ignore')
                                
                                if key_str == 'CompanyName':
                                    dll.company = val_str
                                elif key_str == 'FileDescription':
                                    dll.description = val_str
                                elif key_str == 'FileVersion':
                                    dll.version = val_str
            
            # Check signature (basic)
            dll.is_signed = hasattr(pe, 'DIRECTORY_ENTRY_SECURITY')
            
            pe.close()
            
        except Exception as e:
            logger.debug(f"PE parse error for {dll.name}: {e}")
    
    def set_baseline(self):
        """Set current DLLs as baseline for comparison."""
        with self._lock:
            self._baseline = set(self._dlls.keys())
        logger.info(f"DLL baseline set: {len(self._baseline)} modules")
    
    def get_dlls(self) -> List[DLLInfo]:
        """Get all loaded DLLs."""
        with self._lock:
            return list(self._dlls.values())
    
    def get_suspicious_dlls(self) -> List[DLLInfo]:
        """Get DLLs with suspicious characteristics."""
        with self._lock:
            return [d for d in self._dlls.values() if d.is_suspicious]
    
    def get_non_system_dlls(self) -> List[DLLInfo]:
        """Get non-system DLLs."""
        with self._lock:
            return [d for d in self._dlls.values() if not d.is_system_dll]
    
    def get_new_dlls(self) -> List[DLLInfo]:
        """Get DLLs loaded after baseline."""
        with self._lock:
            return [d for d in self._dlls.values() if d.name.lower() not in self._baseline]
    
    def get_events(self) -> List[DLLLoadEvent]:
        """Get DLL load/unload events."""
        with self._lock:
            return list(self._events)
    
    def get_statistics(self) -> Dict[str, any]:
        """Get DLL statistics."""
        with self._lock:
            dlls = list(self._dlls.values())
            return {
                'total_dlls': len(dlls),
                'system_dlls': len([d for d in dlls if d.is_system_dll]),
                'non_system_dlls': len([d for d in dlls if not d.is_system_dll]),
                'suspicious_dlls': len([d for d in dlls if d.is_suspicious]),
                'temp_dlls': len([d for d in dlls if d.is_temp_dll]),
                'unsigned_dlls': len([d for d in dlls if not d.is_signed and not d.is_system_dll]),
                'total_events': len(self._events)
            }
    
    def detect_injection(self) -> List[str]:
        """Detect potential DLL injection indicators."""
        indicators = []
        
        with self._lock:
            # DLLs from temp
            temp_dlls = [d for d in self._dlls.values() if d.is_temp_dll]
            if temp_dlls:
                indicators.append(f"DLLs loaded from temp: {', '.join(d.name for d in temp_dlls)}")
            
            # New DLLs after baseline
            if self._baseline:
                new_dlls = [d for d in self._dlls.values() if d.name.lower() not in self._baseline]
                if new_dlls:
                    indicators.append(f"New DLLs after baseline: {', '.join(d.name for d in new_dlls)}")
            
            # Unsigned non-system DLLs
            unsigned = [d for d in self._dlls.values() if d.is_suspicious]
            if unsigned:
                names = [d.name for d in unsigned[:5]]  # Limit to 5
                indicators.append(f"Suspicious DLLs: {', '.join(names)}")
        
        return indicators
    
    def clear(self):
        """Clear events and baseline."""
        with self._lock:
            self._events.clear()
            self._baseline.clear()


