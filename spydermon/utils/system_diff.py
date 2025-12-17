"""
System Diff - Compare system state before and after process execution
Tracks file system, registry, and service changes
"""

import os
import hashlib
from typing import Dict, List, Optional, Set
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from loguru import logger

try:
    import winreg
    HAS_WINREG = True
except ImportError:
    HAS_WINREG = False

try:
    import win32service
    import win32con
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False


@dataclass
class FileState:
    """State of a file."""
    path: str
    exists: bool
    size: int = 0
    modified: Optional[datetime] = None
    hash_md5: str = ""


@dataclass
class ServiceState:
    """State of a Windows service."""
    name: str
    display_name: str
    status: str
    start_type: str
    binary_path: str


@dataclass
class SystemSnapshot:
    """Complete system state snapshot."""
    timestamp: datetime
    files: Dict[str, FileState] = field(default_factory=dict)
    registry: Dict[str, List[tuple]] = field(default_factory=dict)
    services: Dict[str, ServiceState] = field(default_factory=dict)


@dataclass
class FileChange:
    """Represents a file change."""
    path: str
    change_type: str  # CREATED, MODIFIED, DELETED
    old_size: int = 0
    new_size: int = 0
    old_hash: str = ""
    new_hash: str = ""


@dataclass
class RegistryChange:
    """Represents a registry change."""
    path: str
    value_name: str
    change_type: str  # CREATED, MODIFIED, DELETED
    old_value: str = ""
    new_value: str = ""


@dataclass
class ServiceChange:
    """Represents a service change."""
    name: str
    change_type: str  # CREATED, MODIFIED, DELETED
    details: str = ""


@dataclass
class SystemDiff:
    """Differences between two system snapshots."""
    before_time: datetime
    after_time: datetime
    file_changes: List[FileChange] = field(default_factory=list)
    registry_changes: List[RegistryChange] = field(default_factory=list)
    service_changes: List[ServiceChange] = field(default_factory=list)
    
    @property
    def total_changes(self) -> int:
        return len(self.file_changes) + len(self.registry_changes) + len(self.service_changes)
    
    @property
    def has_changes(self) -> bool:
        return self.total_changes > 0


class SystemDiffAnalyzer:
    """
    Analyze system changes before and after process execution.
    
    Takes snapshots of files, registry, and services to detect modifications.
    """
    
    # Directories to monitor for file changes
    MONITORED_DIRS = [
        os.path.expandvars(r"%TEMP%"),
        os.path.expandvars(r"%APPDATA%"),
        os.path.expandvars(r"%LOCALAPPDATA%"),
        os.path.expandvars(r"%USERPROFILE%\Desktop"),
        os.path.expandvars(r"%USERPROFILE%\Documents"),
        r"C:\Windows\System32",
        r"C:\Windows\Temp",
    ]
    
    # Registry keys to monitor
    MONITORED_REGISTRY = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    ] if HAS_WINREG else []
    
    def __init__(self, max_file_depth: int = 2, max_files_per_dir: int = 100):
        self._max_depth = max_file_depth
        self._max_files = max_files_per_dir
        self._before_snapshot: Optional[SystemSnapshot] = None
        self._after_snapshot: Optional[SystemSnapshot] = None
    
    def take_before_snapshot(self):
        """Take snapshot before process execution."""
        self._before_snapshot = self._take_snapshot()
        logger.info(f"Before snapshot taken: {len(self._before_snapshot.files)} files, "
                   f"{len(self._before_snapshot.services)} services")
    
    def take_after_snapshot(self):
        """Take snapshot after process execution."""
        self._after_snapshot = self._take_snapshot()
        logger.info(f"After snapshot taken: {len(self._after_snapshot.files)} files")
    
    def _take_snapshot(self) -> SystemSnapshot:
        """Take a complete system snapshot."""
        snapshot = SystemSnapshot(timestamp=datetime.now())
        
        # Files
        for dir_path in self.MONITORED_DIRS:
            if os.path.exists(dir_path):
                self._snapshot_directory(snapshot, dir_path, 0)
        
        # Registry
        if HAS_WINREG:
            for hive, path in self.MONITORED_REGISTRY:
                self._snapshot_registry(snapshot, hive, path)
        
        # Services
        if HAS_WIN32:
            self._snapshot_services(snapshot)
        
        return snapshot
    
    def _snapshot_directory(self, snapshot: SystemSnapshot, dir_path: str, depth: int):
        """Snapshot files in a directory."""
        if depth > self._max_depth:
            return
        
        try:
            entries = list(os.scandir(dir_path))[:self._max_files]
            
            for entry in entries:
                try:
                    if entry.is_file():
                        stat = entry.stat()
                        file_state = FileState(
                            path=entry.path,
                            exists=True,
                            size=stat.st_size,
                            modified=datetime.fromtimestamp(stat.st_mtime)
                        )
                        
                        # Hash small files
                        if stat.st_size < 1024 * 1024:  # < 1MB
                            try:
                                with open(entry.path, 'rb') as f:
                                    file_state.hash_md5 = hashlib.md5(f.read()).hexdigest()
                            except:
                                pass
                        
                        snapshot.files[entry.path] = file_state
                        
                    elif entry.is_dir() and not entry.name.startswith('.'):
                        self._snapshot_directory(snapshot, entry.path, depth + 1)
                        
                except Exception as e:
                    pass
                    
        except Exception as e:
            logger.debug(f"Could not snapshot {dir_path}: {e}")
    
    def _snapshot_registry(self, snapshot: SystemSnapshot, hive, path: str):
        """Snapshot registry key values."""
        try:
            hive_name = {
                winreg.HKEY_CURRENT_USER: "HKCU",
                winreg.HKEY_LOCAL_MACHINE: "HKLM",
            }.get(hive, "UNKNOWN")
            
            key = winreg.OpenKey(hive, path, 0, winreg.KEY_READ)
            values = []
            
            i = 0
            while True:
                try:
                    name, data, vtype = winreg.EnumValue(key, i)
                    values.append((name, str(data)[:200], vtype))
                    i += 1
                except OSError:
                    break
            
            snapshot.registry[f"{hive_name}\\{path}"] = values
            winreg.CloseKey(key)
            
        except Exception as e:
            pass
    
    def _snapshot_services(self, snapshot: SystemSnapshot):
        """Snapshot Windows services."""
        if not HAS_WIN32:
            return
        
        try:
            scm = win32service.OpenSCManager(None, None, win32con.SC_MANAGER_ENUMERATE_SERVICE)
            services = win32service.EnumServicesStatus(scm)
            
            for svc_name, display_name, status in services:
                try:
                    svc_handle = win32service.OpenService(scm, svc_name, win32con.SERVICE_QUERY_CONFIG)
                    config = win32service.QueryServiceConfig(svc_handle)
                    
                    snapshot.services[svc_name] = ServiceState(
                        name=svc_name,
                        display_name=display_name,
                        status=self._service_status_name(status[1]),
                        start_type=self._start_type_name(config[1]),
                        binary_path=config[3] if config[3] else ""
                    )
                    
                    win32service.CloseServiceHandle(svc_handle)
                except:
                    pass
            
            win32service.CloseServiceHandle(scm)
            
        except Exception as e:
            logger.debug(f"Could not snapshot services: {e}")
    
    def compute_diff(self) -> Optional[SystemDiff]:
        """Compute differences between before and after snapshots."""
        if not self._before_snapshot or not self._after_snapshot:
            return None
        
        diff = SystemDiff(
            before_time=self._before_snapshot.timestamp,
            after_time=self._after_snapshot.timestamp
        )
        
        # File changes
        before_files = set(self._before_snapshot.files.keys())
        after_files = set(self._after_snapshot.files.keys())
        
        # New files
        for path in after_files - before_files:
            after = self._after_snapshot.files[path]
            diff.file_changes.append(FileChange(
                path=path,
                change_type="CREATED",
                new_size=after.size,
                new_hash=after.hash_md5
            ))
        
        # Deleted files
        for path in before_files - after_files:
            before = self._before_snapshot.files[path]
            diff.file_changes.append(FileChange(
                path=path,
                change_type="DELETED",
                old_size=before.size,
                old_hash=before.hash_md5
            ))
        
        # Modified files
        for path in before_files & after_files:
            before = self._before_snapshot.files[path]
            after = self._after_snapshot.files[path]
            
            if before.hash_md5 != after.hash_md5 or before.size != after.size:
                diff.file_changes.append(FileChange(
                    path=path,
                    change_type="MODIFIED",
                    old_size=before.size,
                    new_size=after.size,
                    old_hash=before.hash_md5,
                    new_hash=after.hash_md5
                ))
        
        # Registry changes
        for path, after_values in self._after_snapshot.registry.items():
            before_values = self._before_snapshot.registry.get(path, [])
            before_names = {v[0]: v for v in before_values}
            after_names = {v[0]: v for v in after_values}
            
            for name in set(after_names.keys()) - set(before_names.keys()):
                diff.registry_changes.append(RegistryChange(
                    path=path,
                    value_name=name,
                    change_type="CREATED",
                    new_value=str(after_names[name][1])
                ))
            
            for name in set(before_names.keys()) - set(after_names.keys()):
                diff.registry_changes.append(RegistryChange(
                    path=path,
                    value_name=name,
                    change_type="DELETED",
                    old_value=str(before_names[name][1])
                ))
            
            for name in set(before_names.keys()) & set(after_names.keys()):
                if before_names[name][1] != after_names[name][1]:
                    diff.registry_changes.append(RegistryChange(
                        path=path,
                        value_name=name,
                        change_type="MODIFIED",
                        old_value=str(before_names[name][1]),
                        new_value=str(after_names[name][1])
                    ))
        
        # Service changes
        for name, after_svc in self._after_snapshot.services.items():
            if name not in self._before_snapshot.services:
                diff.service_changes.append(ServiceChange(
                    name=name,
                    change_type="CREATED",
                    details=f"{after_svc.display_name} ({after_svc.binary_path})"
                ))
        
        for name in self._before_snapshot.services:
            if name not in self._after_snapshot.services:
                diff.service_changes.append(ServiceChange(
                    name=name,
                    change_type="DELETED"
                ))
        
        logger.info(f"System diff computed: {diff.total_changes} changes")
        return diff
    
    def _service_status_name(self, status: int) -> str:
        if not HAS_WIN32:
            return "UNKNOWN"
        statuses = {
            win32con.SERVICE_STOPPED: "STOPPED",
            win32con.SERVICE_START_PENDING: "START_PENDING",
            win32con.SERVICE_STOP_PENDING: "STOP_PENDING",
            win32con.SERVICE_RUNNING: "RUNNING",
            win32con.SERVICE_CONTINUE_PENDING: "CONTINUE_PENDING",
            win32con.SERVICE_PAUSE_PENDING: "PAUSE_PENDING",
            win32con.SERVICE_PAUSED: "PAUSED",
        }
        return statuses.get(status, f"UNKNOWN_{status}")
    
    def _start_type_name(self, start_type: int) -> str:
        if not HAS_WIN32:
            return "UNKNOWN"
        types = {
            win32con.SERVICE_BOOT_START: "BOOT_START",
            win32con.SERVICE_SYSTEM_START: "SYSTEM_START",
            win32con.SERVICE_AUTO_START: "AUTO_START",
            win32con.SERVICE_DEMAND_START: "DEMAND_START",
            win32con.SERVICE_DISABLED: "DISABLED",
        }
        return types.get(start_type, f"UNKNOWN_{start_type}")


