"""
Process Manager for Cage
Handles process execution, monitoring, and control.
"""

import subprocess
import threading
import time
from typing import Optional, Callable
from dataclasses import dataclass
from datetime import datetime

import psutil
from PyQt6.QtCore import QObject, pyqtSignal
from loguru import logger


@dataclass
class ProcessMetrics:
    """Container for process metrics."""
    cpu_percent: float = 0.0
    memory_mb: float = 0.0
    threads: int = 0
    io_read_kb: float = 0.0
    io_write_kb: float = 0.0
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()


class ProcessManager(QObject):
    """
    Manages process execution with logging and metrics collection.
    Uses Windows Job Objects for resource limiting.
    """
    
    # Signals
    log_received = pyqtSignal(str, str)  # message, level
    metrics_updated = pyqtSignal(float, float, int, float, float, float, float)  # cpu, mem, threads, io_r, io_w, net_sent, net_recv
    connections_updated = pyqtSignal(list)  # network connections list
    files_updated = pyqtSignal(list, list)  # current_files, history
    memory_strings_found = pyqtSignal(list)  # list of MemoryString
    process_started = pyqtSignal()
    process_stopped = pyqtSignal()
    error_occurred = pyqtSignal(str)
    
    def __init__(self):
        super().__init__()
        self._process: Optional[subprocess.Popen] = None
        self._psutil_process: Optional[psutil.Process] = None
        self._is_running = False
        self._is_paused = False
        self._log_collection_enabled = True
        self._metrics_collection_enabled = True
        self._cpu_limit = 0
        self._memory_limit = 0
        self._log_thread: Optional[threading.Thread] = None
        self._stop_event = threading.Event()
        # Network tracking
        self._last_net_io = None
        self._process_connections = []
        # File and memory monitors
        self._file_monitor = None
        self._memory_reader = None
        self._init_monitors()
    
    @property
    def is_running(self) -> bool:
        """Return whether a process is running."""
        return self._is_running and self._process is not None
    
    @property
    def is_paused(self) -> bool:
        """Return whether the process is paused."""
        return self._is_paused
    
    def start(self, executable_path: str, cpu_limit: int = 0, memory_limit: int = 0):
        """
        Start a process inside the cage.
        
        Args:
            executable_path: Path to the executable
            cpu_limit: CPU limit percentage (0 = no limit)
            memory_limit: Memory limit in MB (0 = no limit)
        """
        if self.is_running:
            self.error_occurred.emit("A process is already running.")
            return
        
        try:
            self._cpu_limit = cpu_limit
            self._memory_limit = memory_limit
            self._stop_event.clear()
            
            # Start the process
            logger.info(f"Starting process: {executable_path}")
            self._process = subprocess.Popen(
                [executable_path],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                stdin=subprocess.PIPE,
                creationflags=subprocess.CREATE_NEW_PROCESS_GROUP
            )
            
            self._psutil_process = psutil.Process(self._process.pid)
            self._is_running = True
            self._is_paused = False
            
            # Apply resource limits
            if cpu_limit > 0 or memory_limit > 0:
                self._apply_resource_limits()
            
            # Start log collection thread
            self._log_thread = threading.Thread(target=self._collect_logs, daemon=True)
            self._log_thread.start()
            
            self.log_received.emit(f"Process started: PID {self._process.pid}", "INFO")
            self.process_started.emit()
            
        except FileNotFoundError:
            self.error_occurred.emit(f"Executable not found: {executable_path}")
        except PermissionError:
            self.error_occurred.emit(f"Permission denied: {executable_path}")
        except Exception as e:
            self.error_occurred.emit(f"Error starting process: {str(e)}")
    
    def pause(self):
        """Pause the running process."""
        if not self.is_running or self._is_paused:
            return
        
        try:
            self._psutil_process.suspend()
            self._is_paused = True
            self.log_received.emit("Process paused", "INFO")
        except Exception as e:
            self.error_occurred.emit(f"Error pausing: {str(e)}")
    
    def resume(self):
        """Resume a paused process."""
        if not self.is_running or not self._is_paused:
            return
        
        try:
            self._psutil_process.resume()
            self._is_paused = False
            self.log_received.emit("Process resumed", "INFO")
        except Exception as e:
            self.error_occurred.emit(f"Error resuming: {str(e)}")
    
    def stop(self):
        """Stop the running process."""
        if not self.is_running:
            return
        
        try:
            self._stop_event.set()
            
            # Try graceful termination first
            self._process.terminate()
            
            # Wait for process to end
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                # Force kill if not responding
                self._process.kill()
                self._process.wait()
            
            self.log_received.emit("Process stopped", "INFO")
            
        except Exception as e:
            self.error_occurred.emit(f"Error stopping: {str(e)}")
        finally:
            self._cleanup()
    
    def _cleanup(self):
        """Clean up after process ends."""
        self._is_running = False
        self._is_paused = False
        self._process = None
        self._psutil_process = None
        self.process_stopped.emit()
    
    def _collect_logs(self):
        """Thread function to collect stdout/stderr logs."""
        while not self._stop_event.is_set() and self._process:
            try:
                if self._process.poll() is not None:
                    # Process has ended
                    break
                
                # Read stdout
                if self._process.stdout and self._log_collection_enabled:
                    line = self._process.stdout.readline()
                    if line:
                        text = line.decode('utf-8', errors='replace').strip()
                        if text:
                            self.log_received.emit(text, "INFO")
                
                # Small delay to prevent busy waiting
                time.sleep(0.01)
                
            except Exception as e:
                logger.error(f"Log collection error: {e}")
                break
        
        # Check if process ended unexpectedly
        if self._is_running and self._process and self._process.poll() is not None:
            exit_code = self._process.returncode
            self.log_received.emit(f"Process exited with code: {exit_code}", 
                                  "ERROR" if exit_code != 0 else "INFO")
            self._cleanup()
    
    def collect_metrics(self):
        """Collect current process metrics including network."""
        if not self.is_running or not self._metrics_collection_enabled:
            return
        
        try:
            # Get CPU percentage
            cpu = self._psutil_process.cpu_percent()
            
            # Get memory info
            mem_info = self._psutil_process.memory_info()
            memory_mb = mem_info.rss / (1024 * 1024)
            
            # Get thread count
            threads = self._psutil_process.num_threads()
            
            # Get I/O counters
            try:
                io_counters = self._psutil_process.io_counters()
                io_read_kb = io_counters.read_bytes / 1024
                io_write_kb = io_counters.write_bytes / 1024
            except (psutil.AccessDenied, AttributeError):
                io_read_kb = 0
                io_write_kb = 0
            
            # Get network I/O for this process
            net_sent_kb = 0
            net_recv_kb = 0
            try:
                # Get connections for this process
                connections = self._psutil_process.net_connections(kind='inet')
                self._process_connections = connections
                
                # Get system-wide network counters and estimate process usage
                # Note: Per-process network stats require elevated privileges on Windows
                # We track total system network as a proxy when process-specific isn't available
                net_io = psutil.net_io_counters()
                
                if self._last_net_io is not None:
                    # Calculate delta (bytes per second since last check)
                    net_sent_kb = (net_io.bytes_sent - self._last_net_io.bytes_sent) / 1024
                    net_recv_kb = (net_io.bytes_recv - self._last_net_io.bytes_recv) / 1024
                    # Only count if process has active connections
                    if not connections:
                        net_sent_kb = 0
                        net_recv_kb = 0
                
                self._last_net_io = net_io
                
            except (psutil.AccessDenied, AttributeError, psutil.NoSuchProcess):
                connections = []
            
            self.metrics_updated.emit(cpu, memory_mb, threads, io_read_kb, io_write_kb, net_sent_kb, net_recv_kb)
            
            # Emit connections for detailed view
            if connections:
                self.connections_updated.emit(connections)
            
        except psutil.NoSuchProcess:
            # Process has ended
            self._cleanup()
        except Exception as e:
            logger.error(f"Erro na coleta de métricas: {e}")
    
    def _apply_resource_limits(self):
        """Apply CPU and memory limits using Windows Job Objects."""
        try:
            from spydermon.utils.windows import apply_job_limits
            apply_job_limits(
                self._process.pid,
                cpu_limit=self._cpu_limit,
                memory_limit_mb=self._memory_limit
            )
            
            if self._cpu_limit > 0:
                self.log_received.emit(f"Limite de CPU aplicado: {self._cpu_limit}%", "INFO")
            if self._memory_limit > 0:
                self.log_received.emit(f"Limite de memória aplicado: {self._memory_limit} MB", "INFO")
                
        except ImportError:
            self.log_received.emit("Aviso: Limites de recursos não disponíveis", "WARNING")
        except Exception as e:
            self.log_received.emit(f"Erro ao aplicar limites: {str(e)}", "WARNING")
    
    def set_log_collection(self, enabled: bool):
        """Enable/disable log collection."""
        self._log_collection_enabled = enabled
    
    def set_metrics_collection(self, enabled: bool):
        """Enable/disable metrics collection."""
        self._metrics_collection_enabled = enabled
    
    def set_cpu_limit(self, limit: int):
        """Update CPU limit."""
        self._cpu_limit = limit
        if self.is_running:
            self._apply_resource_limits()
    
    def set_memory_limit(self, limit: int):
        """Update memory limit in MB."""
        self._memory_limit = limit
        if self.is_running:
            self._apply_resource_limits()
    
    def _init_monitors(self):
        """Initialize file and memory monitors."""
        try:
            from spydermon.utils.file_monitor import FileAccessMonitor
            self._file_monitor = FileAccessMonitor()
        except ImportError:
            self._file_monitor = None
        
        try:
            from spydermon.utils.memory_reader import MemoryReader
            self._memory_reader = MemoryReader()
        except ImportError:
            self._memory_reader = None
    
    def collect_files(self):
        """Collect open files for the process."""
        if not self.is_running or not self._file_monitor:
            return
        
        try:
            new_files, closed_files = self._file_monitor.update(self._process.pid)
            current = self._file_monitor.get_current_files()
            history = self._file_monitor.get_history()
            
            # Log new files
            for f in new_files:
                self.log_received.emit(f"Arquivo aberto: {f.path}", "INFO")
            
            self.files_updated.emit(current, history)
            
        except Exception as e:
            logger.error(f"Erro ao coletar arquivos: {e}")
    
    def scan_memory(self, max_strings: int = 500):
        """Scan process memory for readable strings."""
        if not self.is_running or not self._memory_reader:
            return
        
        try:
            strings = self._memory_reader.read_process_strings(
                self._process.pid, 
                max_strings=max_strings
            )
            
            if strings:
                self.log_received.emit(f"Memória: {len(strings)} strings encontradas", "INFO")
                self.memory_strings_found.emit(strings)
            
        except Exception as e:
            logger.error(f"Erro ao escanear memória: {e}")
    
    def get_memory_stats(self) -> dict:
        """Get memory scan statistics."""
        if self._memory_reader:
            return self._memory_reader.get_stats()
        return {}
    
    def get_file_stats(self) -> dict:
        """Get file access statistics."""
        if self._file_monitor:
            return self._file_monitor.get_stats()
        return {}



