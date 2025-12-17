"""
Main application module for SpyderMon
Advanced Process Monitor & Analyzer
"""

import sys
from PyQt6.QtWidgets import QApplication
from PyQt6.QtCore import Qt
from spydermon.gui.main_window import MainWindow


def main() -> int:
    """Initialize and run the SpyderMon application."""
    # Enable high DPI scaling
    QApplication.setHighDpiScaleFactorRoundingPolicy(
        Qt.HighDpiScaleFactorRoundingPolicy.PassThrough
    )
    
    app = QApplication(sys.argv)
    app.setApplicationName("SpyderMon")
    app.setApplicationVersion("1.0.0")
    app.setOrganizationName("SpyderMon")
    
    # Apply dark theme
    app.setStyle("Fusion")
    
    window = MainWindow()
    window.show()
    
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())



