"""
Screenshot Capture - Capture process windows and screen
Creates visual timeline of process execution
"""

import ctypes
import os
import threading
from typing import List, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from loguru import logger

try:
    from PIL import Image, ImageGrab
    HAS_PIL = True
except ImportError:
    HAS_PIL = False

try:
    import win32gui
    import win32ui
    import win32con
    import win32process
    HAS_WIN32 = True
except ImportError:
    HAS_WIN32 = False


@dataclass
class Screenshot:
    """Captured screenshot information."""
    timestamp: datetime
    filepath: str
    window_title: str
    width: int
    height: int


class ScreenshotCapture:
    """
    Capture screenshots of a process window or full screen.
    
    Can capture:
    - Full screen
    - Specific window by title
    - Window belonging to a specific PID
    """
    
    def __init__(self, output_dir: str = None):
        self._output_dir = output_dir or os.path.expanduser("~/Documents/Cage/screenshots")
        os.makedirs(self._output_dir, exist_ok=True)
        self._screenshots: List[Screenshot] = []
        self._monitoring = False
        self._thread: Optional[threading.Thread] = None
        self._target_pid: Optional[int] = None
    
    @property
    def available(self) -> bool:
        return HAS_PIL
    
    def capture_screen(self, filename: str = None) -> Optional[Screenshot]:
        """Capture full screen."""
        if not HAS_PIL:
            logger.warning("PIL not installed. Run: pip install Pillow")
            return None
        
        try:
            if not filename:
                filename = f"screen_{datetime.now().strftime('%Y%m%d_%H%M%S')}.png"
            
            filepath = os.path.join(self._output_dir, filename)
            
            img = ImageGrab.grab()
            img.save(filepath)
            
            screenshot = Screenshot(
                timestamp=datetime.now(),
                filepath=filepath,
                window_title="Full Screen",
                width=img.width,
                height=img.height
            )
            
            self._screenshots.append(screenshot)
            logger.info(f"Screenshot saved: {filepath}")
            return screenshot
            
        except Exception as e:
            logger.error(f"Error capturing screen: {e}")
            return None
    
    def capture_window(self, hwnd: int = None, title: str = None, 
                       filename: str = None) -> Optional[Screenshot]:
        """Capture a specific window."""
        if not HAS_WIN32 or not HAS_PIL:
            logger.warning("win32gui or PIL not installed")
            return None
        
        try:
            # Find window
            if hwnd is None:
                if title:
                    hwnd = win32gui.FindWindow(None, title)
                else:
                    hwnd = win32gui.GetForegroundWindow()
            
            if not hwnd:
                logger.warning("Window not found")
                return None
            
            # Get window info
            window_title = win32gui.GetWindowText(hwnd)
            left, top, right, bottom = win32gui.GetWindowRect(hwnd)
            width = right - left
            height = bottom - top
            
            if not filename:
                safe_title = "".join(c for c in window_title[:20] if c.isalnum() or c in ' _-')
                filename = f"window_{safe_title}_{datetime.now().strftime('%H%M%S')}.png"
            
            filepath = os.path.join(self._output_dir, filename)
            
            # Capture window
            img = ImageGrab.grab(bbox=(left, top, right, bottom))
            img.save(filepath)
            
            screenshot = Screenshot(
                timestamp=datetime.now(),
                filepath=filepath,
                window_title=window_title,
                width=width,
                height=height
            )
            
            self._screenshots.append(screenshot)
            logger.info(f"Window screenshot saved: {filepath}")
            return screenshot
            
        except Exception as e:
            logger.error(f"Error capturing window: {e}")
            return None
    
    def capture_process_window(self, pid: int, filename: str = None) -> Optional[Screenshot]:
        """Capture window belonging to a specific process."""
        if not HAS_WIN32:
            return self.capture_screen(filename)
        
        def callback(hwnd, hwnds):
            if win32gui.IsWindowVisible(hwnd):
                _, window_pid = win32process.GetWindowThreadProcessId(hwnd)
                if window_pid == pid:
                    hwnds.append(hwnd)
            return True
        
        hwnds = []
        win32gui.EnumWindows(callback, hwnds)
        
        if hwnds:
            # Capture the first visible window
            return self.capture_window(hwnd=hwnds[0], filename=filename)
        
        # Fall back to screen capture
        return self.capture_screen(filename)
    
    def start_periodic_capture(self, pid: int, interval: float = 5.0):
        """Start periodic screenshot capture for a process."""
        self._target_pid = pid
        self._monitoring = True
        self._thread = threading.Thread(target=self._capture_loop, 
                                        args=(interval,), daemon=True)
        self._thread.start()
        logger.info(f"Started periodic capture for PID {pid} (interval: {interval}s)")
    
    def stop_periodic_capture(self):
        """Stop periodic capture."""
        self._monitoring = False
        if self._thread:
            self._thread.join(timeout=2)
        logger.info("Stopped periodic capture")
    
    def _capture_loop(self, interval: float):
        """Periodic capture loop."""
        import time
        
        while self._monitoring:
            if self._target_pid:
                self.capture_process_window(self._target_pid)
            time.sleep(interval)
    
    def get_screenshots(self) -> List[Screenshot]:
        """Get all captured screenshots."""
        return list(self._screenshots)
    
    def get_timeline(self) -> List[Tuple[datetime, str, str]]:
        """Get timeline of screenshots."""
        return [(s.timestamp, s.window_title, s.filepath) for s in self._screenshots]
    
    def clear(self):
        """Clear screenshot list (does not delete files)."""
        self._screenshots.clear()
    
    def delete_all(self):
        """Delete all captured screenshots."""
        for s in self._screenshots:
            try:
                os.remove(s.filepath)
            except:
                pass
        self._screenshots.clear()


