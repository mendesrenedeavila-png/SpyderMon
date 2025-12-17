"""
Log saver - Automatic log persistence to file
"""

import os
from pathlib import Path
from datetime import datetime
from typing import Optional
import json
from threading import Lock


class LogSaver:
    """Automatically saves logs to file."""
    
    def __init__(self, base_dir: str = None):
        """
        Initialize log saver.
        
        Args:
            base_dir: Base directory for logs. Defaults to user's Documents/Cage/logs
        """
        if base_dir is None:
            docs = Path.home() / "Documents" / "Cage" / "logs"
        else:
            docs = Path(base_dir)
        
        self.base_dir = docs
        self.base_dir.mkdir(parents=True, exist_ok=True)
        
        self._current_session: Optional[Path] = None
        self._log_file = None
        self._json_file = None
        self._lock = Lock()
        self._log_entries = []
    
    def start_session(self, process_name: str) -> Path:
        """
        Start a new logging session.
        
        Args:
            process_name: Name of the process being monitored
            
        Returns:
            Path to the session log file
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        safe_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in process_name)
        
        session_dir = self.base_dir / f"{timestamp}_{safe_name}"
        session_dir.mkdir(parents=True, exist_ok=True)
        
        self._current_session = session_dir
        
        # Create log files
        self._log_file = open(session_dir / "output.log", "w", encoding="utf-8")
        self._json_file = session_dir / "data.json"
        self._log_entries = []
        
        # Write header
        self._log_file.write(f"=" * 60 + "\n")
        self._log_file.write(f"Cage Log Session\n")
        self._log_file.write(f"Process: {process_name}\n")
        self._log_file.write(f"Started: {datetime.now().isoformat()}\n")
        self._log_file.write(f"=" * 60 + "\n\n")
        self._log_file.flush()
        
        return session_dir
    
    def log(self, message: str, level: str = "INFO", category: str = "general"):
        """
        Log a message.
        
        Args:
            message: Log message
            level: Log level (INFO, WARNING, ERROR, DEBUG)
            category: Log category (general, stdout, stderr, metric, network, window)
        """
        if self._log_file is None:
            return
        
        with self._lock:
            timestamp = datetime.now()
            
            # Write to text log
            log_line = f"[{timestamp.strftime('%H:%M:%S.%f')[:-3]}] [{level}] [{category}] {message}\n"
            self._log_file.write(log_line)
            self._log_file.flush()
            
            # Store for JSON
            self._log_entries.append({
                "timestamp": timestamp.isoformat(),
                "level": level,
                "category": category,
                "message": message
            })
    
    def log_metric(self, cpu: float, memory_mb: float, threads: int,
                   io_read_kb: float, io_write_kb: float,
                   net_sent_kb: float = 0, net_recv_kb: float = 0):
        """Log a metrics snapshot."""
        msg = f"CPU={cpu:.1f}% MEM={memory_mb:.0f}MB THR={threads} IO={io_read_kb:.0f}/{io_write_kb:.0f}KB NET=↑{net_sent_kb:.0f}/↓{net_recv_kb:.0f}KB"
        self.log(msg, "INFO", "metric")
    
    def log_connection(self, local_addr: str, remote_addr: str, status: str, service: str = ""):
        """Log a network connection."""
        msg = f"{local_addr} -> {remote_addr} [{status}] {service}"
        self.log(msg, "INFO", "network")
    
    def log_window(self, title: str, class_name: str, action: str = "opened"):
        """Log a window event."""
        msg = f"Window {action}: '{title}' (class: {class_name})"
        self.log(msg, "INFO", "window")
    
    def save_json_data(self, data: dict):
        """Save additional structured data to JSON."""
        if self._json_file is None:
            return
        
        with self._lock:
            full_data = {
                "session": {
                    "start_time": self._log_entries[0]["timestamp"] if self._log_entries else None,
                    "end_time": datetime.now().isoformat(),
                    "log_count": len(self._log_entries)
                },
                "logs": self._log_entries,
                "data": data
            }
            
            with open(self._json_file, "w", encoding="utf-8") as f:
                json.dump(full_data, f, indent=2, ensure_ascii=False)
    
    def end_session(self, summary: dict = None):
        """
        End the current logging session.
        
        Args:
            summary: Optional summary data to include in JSON
        """
        if self._log_file is None:
            return
        
        with self._lock:
            # Write footer
            self._log_file.write(f"\n" + "=" * 60 + "\n")
            self._log_file.write(f"Session ended: {datetime.now().isoformat()}\n")
            self._log_file.write(f"Total entries: {len(self._log_entries)}\n")
            self._log_file.write(f"=" * 60 + "\n")
            
            self._log_file.close()
            self._log_file = None
            
            # Save JSON
            self.save_json_data(summary or {})
    
    def get_session_path(self) -> Optional[Path]:
        """Get the current session directory path."""
        return self._current_session
    
    def get_log_count(self) -> int:
        """Get number of log entries in current session."""
        return len(self._log_entries)


