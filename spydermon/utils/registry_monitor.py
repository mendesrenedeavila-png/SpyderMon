"""
Registry Monitor - Tracks Windows Registry access and modifications
Uses Windows API to monitor registry operations
"""

import ctypes
import threading
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from loguru import logger

try:
    import winreg
    HAS_WINREG = True
except ImportError:
    HAS_WINREG = False


class RegistryOperation(Enum):
    """Registry operation types."""
    OPEN = "OPEN"
    CREATE = "CREATE"
    SET_VALUE = "SET_VALUE"
    DELETE_VALUE = "DELETE_VALUE"
    DELETE_KEY = "DELETE_KEY"
    QUERY = "QUERY"


class RegistryHive(Enum):
    """Registry hive types."""
    HKEY_CLASSES_ROOT = "HKCR"
    HKEY_CURRENT_USER = "HKCU"
    HKEY_LOCAL_MACHINE = "HKLM"
    HKEY_USERS = "HKU"
    HKEY_CURRENT_CONFIG = "HKCC"


@dataclass
class RegistryEvent:
    """Represents a registry access event."""
    timestamp: datetime
    operation: RegistryOperation
    hive: str
    key_path: str
    value_name: Optional[str] = None
    value_data: Optional[str] = None
    value_type: Optional[str] = None
    success: bool = True
    
    @property
    def full_path(self) -> str:
        return f"{self.hive}\\{self.key_path}"
    
    @property
    def is_persistence(self) -> bool:
        """Check if this is a persistence-related key."""
        persistence_paths = [
            "Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "Software\\Microsoft\\Windows\\CurrentVersion\\RunServices",
            "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer\\Run",
            "System\\CurrentControlSet\\Services",
            "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon",
            "Software\\Microsoft\\Active Setup\\Installed Components",
        ]
        return any(p.lower() in self.key_path.lower() for p in persistence_paths)


@dataclass
class RegistrySnapshot:
    """Snapshot of registry state for diff comparison."""
    timestamp: datetime
    keys: Dict[str, List[tuple]] = field(default_factory=dict)  # path -> [(name, value, type)]


class RegistryMonitor:
    """
    Monitor Windows Registry access for a process.
    
    Note: Full registry monitoring requires API hooking (Frida).
    This implementation provides snapshot-based diff detection.
    """
    
    # Common registry paths to monitor
    MONITORED_PATHS = [
        (winreg.HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (winreg.HKEY_CURRENT_USER, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\Run"),
        (winreg.HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, "System\\CurrentControlSet\\Services"),
        (winreg.HKEY_CURRENT_USER, "Software\\Classes\\*\\shell"),
        (winreg.HKEY_LOCAL_MACHINE, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon"),
    ] if HAS_WINREG else []
    
    def __init__(self):
        self._events: List[RegistryEvent] = []
        self._baseline: Optional[RegistrySnapshot] = None
        self._monitoring = False
        self._lock = threading.Lock()
        self._callbacks: List[Callable[[RegistryEvent], None]] = []
    
    def add_callback(self, callback: Callable[[RegistryEvent], None]):
        """Add callback for registry events."""
        self._callbacks.append(callback)
    
    def take_snapshot(self) -> RegistrySnapshot:
        """Take a snapshot of monitored registry keys."""
        if not HAS_WINREG:
            return RegistrySnapshot(timestamp=datetime.now())
        
        snapshot = RegistrySnapshot(timestamp=datetime.now())
        
        for hive, path in self.MONITORED_PATHS:
            try:
                key = winreg.OpenKey(hive, path, 0, winreg.KEY_READ)
                values = []
                
                # Get all values
                i = 0
                while True:
                    try:
                        name, data, vtype = winreg.EnumValue(key, i)
                        values.append((name, str(data)[:100], vtype))
                        i += 1
                    except OSError:
                        break
                
                hive_name = self._hive_name(hive)
                snapshot.keys[f"{hive_name}\\{path}"] = values
                winreg.CloseKey(key)
                
            except Exception as e:
                logger.debug(f"Could not read {path}: {e}")
        
        return snapshot
    
    def set_baseline(self):
        """Set current registry state as baseline."""
        self._baseline = self.take_snapshot()
        logger.info("Registry baseline captured")
    
    def detect_changes(self) -> List[RegistryEvent]:
        """Detect changes since baseline."""
        if not self._baseline:
            return []
        
        current = self.take_snapshot()
        changes = []
        
        # Check for new/modified values
        for path, values in current.keys.items():
            baseline_values = self._baseline.keys.get(path, [])
            baseline_names = {v[0] for v in baseline_values}
            
            for name, data, vtype in values:
                if name not in baseline_names:
                    # New value
                    hive, key_path = self._parse_path(path)
                    changes.append(RegistryEvent(
                        timestamp=datetime.now(),
                        operation=RegistryOperation.SET_VALUE,
                        hive=hive,
                        key_path=key_path,
                        value_name=name,
                        value_data=data,
                        value_type=self._type_name(vtype)
                    ))
                else:
                    # Check if modified
                    old_value = next((v for v in baseline_values if v[0] == name), None)
                    if old_value and old_value[1] != data:
                        hive, key_path = self._parse_path(path)
                        changes.append(RegistryEvent(
                            timestamp=datetime.now(),
                            operation=RegistryOperation.SET_VALUE,
                            hive=hive,
                            key_path=key_path,
                            value_name=name,
                            value_data=f"{old_value[1]} → {data}",
                            value_type=self._type_name(vtype)
                        ))
        
        # Check for deleted values
        for path, baseline_values in self._baseline.keys.items():
            current_values = current.keys.get(path, [])
            current_names = {v[0] for v in current_values}
            
            for name, data, vtype in baseline_values:
                if name not in current_names:
                    hive, key_path = self._parse_path(path)
                    changes.append(RegistryEvent(
                        timestamp=datetime.now(),
                        operation=RegistryOperation.DELETE_VALUE,
                        hive=hive,
                        key_path=key_path,
                        value_name=name
                    ))
        
        with self._lock:
            self._events.extend(changes)
        
        for event in changes:
            for callback in self._callbacks:
                try:
                    callback(event)
                except Exception as e:
                    logger.error(f"Registry callback error: {e}")
        
        return changes
    
    def get_events(self) -> List[RegistryEvent]:
        """Get all recorded events."""
        with self._lock:
            return list(self._events)
    
    def clear_events(self):
        """Clear recorded events."""
        with self._lock:
            self._events.clear()
    
    def _hive_name(self, hive) -> str:
        """Get hive name."""
        if not HAS_WINREG:
            return "UNKNOWN"
        names = {
            winreg.HKEY_CLASSES_ROOT: "HKCR",
            winreg.HKEY_CURRENT_USER: "HKCU",
            winreg.HKEY_LOCAL_MACHINE: "HKLM",
            winreg.HKEY_USERS: "HKU",
            winreg.HKEY_CURRENT_CONFIG: "HKCC",
        }
        return names.get(hive, "UNKNOWN")
    
    def _parse_path(self, full_path: str) -> tuple:
        """Parse full path into hive and key."""
        parts = full_path.split("\\", 1)
        return parts[0], parts[1] if len(parts) > 1 else ""
    
    def _type_name(self, vtype: int) -> str:
        """Get registry value type name."""
        if not HAS_WINREG:
            return "UNKNOWN"
        types = {
            winreg.REG_SZ: "REG_SZ",
            winreg.REG_EXPAND_SZ: "REG_EXPAND_SZ",
            winreg.REG_BINARY: "REG_BINARY",
            winreg.REG_DWORD: "REG_DWORD",
            winreg.REG_MULTI_SZ: "REG_MULTI_SZ",
            winreg.REG_QWORD: "REG_QWORD",
        }
        return types.get(vtype, f"TYPE_{vtype}")


