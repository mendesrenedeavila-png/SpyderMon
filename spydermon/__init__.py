"""
SpyderMon - Advanced Process Monitor and Analyzer for Windows

SpyderMon is an advanced process monitor for Windows with a modern graphical interface.
Designed for security researchers, malware analysts, and developers.

Features:
- Real-time metrics (CPU, memory, threads, I/O)
- Network connection analysis with service detection
- File access tracking
- Memory string extraction
- PE file analysis (imports, exports, sections, security)
- Live logging (stdout/stderr)
- Reverse engineering tools
- YARA scanning
- VirusTotal integration
- Comprehensive reporting (PDF, JSON, HTML, YARA)

Usage:
    $ spydermon
    $ python -m cage

Author: SpyderMon Project
License: MIT
"""

__version__ = "1.0.0"
__author__ = "SpyderMon Project"
__license__ = "MIT"

from spydermon.app import main

__all__ = ["main", "__version__"]


