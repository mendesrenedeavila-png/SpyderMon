"""
Child Process Tracker - Monitors process tree and child processes
Detects suspicious process spawning behavior
"""

import psutil
import threading
from typing import Dict, List, Optional, Callable, Set
from dataclasses import dataclass, field
from datetime import datetime
from loguru import logger


@dataclass
class ProcessNode:
    """Represents a process in the tree."""
    pid: int
    name: str
    exe: str
    cmdline: str
    create_time: datetime
    parent_pid: Optional[int] = None
    children: List['ProcessNode'] = field(default_factory=list)
    
    @property
    def is_suspicious(self) -> bool:
        """Check if process spawn is suspicious."""
        suspicious_names = [
            "cmd.exe", "powershell.exe", "pwsh.exe",
            "wscript.exe", "cscript.exe", "mshta.exe",
            "regsvr32.exe", "rundll32.exe", "certutil.exe",
            "bitsadmin.exe", "msiexec.exe"
        ]
        return self.name.lower() in suspicious_names


@dataclass
class SpawnEvent:
    """Process spawn event."""
    timestamp: datetime
    parent_pid: int
    parent_name: str
    child_pid: int
    child_name: str
    child_exe: str
    child_cmdline: str
    is_suspicious: bool = False


class ChildProcessTracker:
    """
    Track child processes spawned by a monitored process.
    
    Uses polling to detect new children and builds a process tree.
    """
    
    def __init__(self, poll_interval: float = 0.5):
        self._root_pid: Optional[int] = None
        self._known_pids: Set[int] = set()
        self._process_tree: Dict[int, ProcessNode] = {}
        self._spawn_events: List[SpawnEvent] = []
        self._monitoring = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self._poll_interval = poll_interval
        self._callbacks: List[Callable[[SpawnEvent], None]] = []
    
    def add_callback(self, callback: Callable[[SpawnEvent], None]):
        """Add callback for spawn events."""
        self._callbacks.append(callback)
    
    def start_monitoring(self, pid: int):
        """Start monitoring a process for child spawning."""
        self._root_pid = pid
        self._known_pids = {pid}
        self._monitoring = True
        
        # Create root node
        try:
            proc = psutil.Process(pid)
            self._process_tree[pid] = ProcessNode(
                pid=pid,
                name=proc.name(),
                exe=proc.exe() if proc.exe() else "",
                cmdline=" ".join(proc.cmdline()) if proc.cmdline() else "",
                create_time=datetime.fromtimestamp(proc.create_time())
            )
        except Exception as e:
            logger.warning(f"Could not get root process info: {e}")
        
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()
        logger.info(f"Started child process monitoring for PID {pid}")
    
    def stop_monitoring(self):
        """Stop monitoring."""
        self._monitoring = False
        if self._thread:
            self._thread.join(timeout=2)
        logger.info("Stopped child process monitoring")
    
    def _monitor_loop(self):
        """Main monitoring loop."""
        import time
        
        while self._monitoring:
            try:
                self._check_for_children()
            except Exception as e:
                logger.debug(f"Monitor loop error: {e}")
            time.sleep(self._poll_interval)
    
    def _check_for_children(self):
        """Check for new child processes."""
        if not self._root_pid:
            return
        
        try:
            # Get all descendants
            root = psutil.Process(self._root_pid)
            children = root.children(recursive=True)
            
            for child in children:
                if child.pid not in self._known_pids:
                    self._known_pids.add(child.pid)
                    self._record_spawn(child)
                    
        except psutil.NoSuchProcess:
            pass
        except Exception as e:
            logger.debug(f"Error checking children: {e}")
    
    def _record_spawn(self, proc: psutil.Process):
        """Record a new child spawn."""
        try:
            parent = proc.parent()
            
            node = ProcessNode(
                pid=proc.pid,
                name=proc.name(),
                exe=proc.exe() if proc.exe() else "",
                cmdline=" ".join(proc.cmdline()) if proc.cmdline() else "",
                create_time=datetime.fromtimestamp(proc.create_time()),
                parent_pid=parent.pid if parent else None
            )
            
            event = SpawnEvent(
                timestamp=datetime.now(),
                parent_pid=parent.pid if parent else 0,
                parent_name=parent.name() if parent else "Unknown",
                child_pid=proc.pid,
                child_name=proc.name(),
                child_exe=node.exe,
                child_cmdline=node.cmdline,
                is_suspicious=node.is_suspicious
            )
            
            with self._lock:
                self._process_tree[proc.pid] = node
                self._spawn_events.append(event)
                
                # Update parent node
                if parent and parent.pid in self._process_tree:
                    self._process_tree[parent.pid].children.append(node)
            
            logger.info(f"Child process detected: {proc.name()} (PID {proc.pid})")
            
            # Notify callbacks
            for callback in self._callbacks:
                try:
                    callback(event)
                except Exception as e:
                    logger.error(f"Spawn callback error: {e}")
                    
        except Exception as e:
            logger.debug(f"Error recording spawn: {e}")
    
    def get_process_tree(self) -> Optional[ProcessNode]:
        """Get the process tree starting from root."""
        with self._lock:
            if self._root_pid and self._root_pid in self._process_tree:
                return self._process_tree[self._root_pid]
        return None
    
    def get_spawn_events(self) -> List[SpawnEvent]:
        """Get all spawn events."""
        with self._lock:
            return list(self._spawn_events)
    
    def get_all_processes(self) -> List[ProcessNode]:
        """Get all tracked processes."""
        with self._lock:
            return list(self._process_tree.values())
    
    def get_suspicious_spawns(self) -> List[SpawnEvent]:
        """Get only suspicious spawn events."""
        with self._lock:
            return [e for e in self._spawn_events if e.is_suspicious]
    
    def clear(self):
        """Clear all tracked data."""
        with self._lock:
            self._spawn_events.clear()
            self._process_tree.clear()
            self._known_pids.clear()


