"""
File access monitor - Tracks files opened by a process
"""

import psutil
from typing import List, Dict, Set, Optional
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from collections import defaultdict


@dataclass
class FileAccess:
    """Represents a file access by the process."""
    path: str
    mode: str  # 'r' = read, 'w' = write, 'rw' = read/write
    fd: int  # file descriptor
    timestamp: datetime = field(default_factory=datetime.now)
    
    @property
    def filename(self) -> str:
        return Path(self.path).name
    
    @property
    def extension(self) -> str:
        return Path(self.path).suffix.lower()
    
    @property
    def directory(self) -> str:
        return str(Path(self.path).parent)
    
    def to_dict(self) -> Dict:
        return {
            "path": self.path,
            "filename": self.filename,
            "extension": self.extension,
            "directory": self.directory,
            "mode": self.mode,
            "fd": self.fd,
            "timestamp": self.timestamp.isoformat()
        }


# File type categories
FILE_CATEGORIES = {
    "document": [".doc", ".docx", ".pdf", ".txt", ".rtf", ".odt", ".xls", ".xlsx", ".ppt", ".pptx"],
    "code": [".py", ".js", ".ts", ".java", ".cpp", ".c", ".h", ".cs", ".go", ".rs", ".rb", ".php"],
    "config": [".json", ".xml", ".yaml", ".yml", ".ini", ".cfg", ".conf", ".toml", ".env"],
    "database": [".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".sql"],
    "image": [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".svg", ".webp"],
    "audio": [".mp3", ".wav", ".ogg", ".flac", ".aac", ".m4a"],
    "video": [".mp4", ".avi", ".mkv", ".mov", ".wmv", ".webm"],
    "archive": [".zip", ".rar", ".7z", ".tar", ".gz", ".bz2"],
    "executable": [".exe", ".dll", ".so", ".dylib", ".sys"],
    "log": [".log", ".logs"],
    "temp": [".tmp", ".temp", ".cache"],
}


class FileAccessMonitor:
    """Monitor file access patterns of a process."""
    
    def __init__(self):
        self._current_files: Dict[str, FileAccess] = {}
        self._file_history: List[FileAccess] = []
        self._access_count: Dict[str, int] = defaultdict(int)
        self._category_stats: Dict[str, int] = defaultdict(int)
        self._directory_stats: Dict[str, int] = defaultdict(int)
    
    def get_open_files(self, pid: int) -> List[FileAccess]:
        """Get currently open files for a process."""
        files = []
        try:
            proc = psutil.Process(pid)
            for f in proc.open_files():
                # Determine mode
                mode = "r"
                if hasattr(f, 'mode'):
                    if 'w' in str(f.mode).lower():
                        mode = "w"
                    elif 'a' in str(f.mode).lower():
                        mode = "w"
                    if 'r' in str(f.mode).lower() and mode == "w":
                        mode = "rw"
                
                file_access = FileAccess(
                    path=f.path,
                    mode=mode,
                    fd=f.fd if hasattr(f, 'fd') else -1
                )
                files.append(file_access)
                
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass
        
        return files
    
    def update(self, pid: int) -> tuple:
        """
        Update file tracking and return (new_files, closed_files).
        """
        current = self.get_open_files(pid)
        current_paths = {f.path for f in current}
        tracked_paths = set(self._current_files.keys())
        
        # Find new files
        new_paths = current_paths - tracked_paths
        new_files = [f for f in current if f.path in new_paths]
        
        # Find closed files
        closed_paths = tracked_paths - current_paths
        closed_files = [self._current_files[p] for p in closed_paths]
        
        # Update tracking
        for f in new_files:
            self._current_files[f.path] = f
            self._file_history.append(f)
            self._access_count[f.path] += 1
            self._directory_stats[f.directory] += 1
            
            # Categorize
            category = self._get_category(f.extension)
            self._category_stats[category] += 1
        
        for path in closed_paths:
            del self._current_files[path]
        
        return new_files, closed_files
    
    def _get_category(self, extension: str) -> str:
        """Get file category from extension."""
        for category, extensions in FILE_CATEGORIES.items():
            if extension in extensions:
                return category
        return "other"
    
    def get_current_files(self) -> List[FileAccess]:
        """Get all currently open files."""
        return list(self._current_files.values())
    
    def get_history(self) -> List[FileAccess]:
        """Get history of all files ever opened."""
        return self._file_history.copy()
    
    def get_stats(self) -> Dict:
        """Get file access statistics."""
        return {
            "total_accesses": len(self._file_history),
            "unique_files": len(self._access_count),
            "currently_open": len(self._current_files),
            "by_category": dict(self._category_stats),
            "by_directory": dict(self._directory_stats),
            "most_accessed": sorted(
                self._access_count.items(),
                key=lambda x: x[1],
                reverse=True
            )[:10]
        }
    
    def get_database_files(self) -> List[FileAccess]:
        """Get files that look like database files."""
        db_extensions = [".db", ".sqlite", ".sqlite3", ".mdb", ".accdb", ".ldf", ".mdf"]
        return [
            f for f in self._file_history
            if f.extension in db_extensions
        ]
    
    def clear(self):
        """Clear all tracking data."""
        self._current_files.clear()
        self._file_history.clear()
        self._access_count.clear()
        self._category_stats.clear()
        self._directory_stats.clear()


