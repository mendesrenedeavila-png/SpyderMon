"""
Windows Sandbox Integration - Execute files in isolated environment
Uses Windows Sandbox feature (Windows 10/11 Pro required)

Windows Sandbox runs a clean Windows instance that is discarded after closing.
This provides safe malware analysis without affecting the host system.
"""

import os
import subprocess
import tempfile
from typing import Optional
from dataclasses import dataclass
from loguru import logger


@dataclass
class SandboxConfig:
    """Configuration for Windows Sandbox execution."""
    file_path: str
    read_only: bool = True
    networking: bool = False  # Disabled by default for security
    virtual_gpu: bool = False
    clipboard_redirection: bool = False
    printer_redirection: bool = False
    audio_input: bool = False
    video_input: bool = False
    protected_client: bool = True
    memory_in_mb: int = 4096
    
    # Startup commands
    auto_execute: bool = False  # Auto-run the file in sandbox


class WindowsSandbox:
    """
    Windows Sandbox integration for safe malware analysis.
    
    Usage:
        sandbox = WindowsSandbox()
        if sandbox.is_available:
            sandbox.run_file("malware.exe", networking=False)
    """
    
    SANDBOX_EXE = "WindowsSandbox.exe"
    
    def __init__(self):
        self._wsb_config_dir = os.path.join(os.path.expanduser("~"), ".spydermon", "sandbox")
        os.makedirs(self._wsb_config_dir, exist_ok=True)
    
    @property
    def is_available(self) -> bool:
        """Check if Windows Sandbox is available on this system."""
        # Check if Windows Sandbox feature is enabled
        try:
            # Try to find WindowsSandbox.exe
            result = subprocess.run(
                ["where", "WindowsSandbox.exe"],
                capture_output=True,
                text=True,
                timeout=5
            )
            if result.returncode == 0:
                return True
            
            # Check common paths
            common_paths = [
                r"C:\Windows\System32\WindowsSandbox.exe",
                os.path.expandvars(r"%SystemRoot%\System32\WindowsSandbox.exe")
            ]
            for path in common_paths:
                if os.path.exists(path):
                    return True
            
            return False
        except Exception as e:
            logger.warning(f"Could not check Windows Sandbox availability: {e}")
            return False
    
    def get_status_message(self) -> str:
        """Get human-readable status message."""
        if self.is_available:
            return "Windows Sandbox is available"
        else:
            return (
                "Windows Sandbox is not available.\n\n"
                "Requirements:\n"
                "• Windows 10/11 Pro, Enterprise, or Education\n"
                "• Virtualization enabled in BIOS\n"
                "• Enable feature: Settings > Apps > Optional Features > Windows Sandbox"
            )
    
    def create_wsb_config(self, config: SandboxConfig) -> str:
        """Create a .wsb configuration file for Windows Sandbox."""
        
        # Get the directory and filename
        file_dir = os.path.dirname(os.path.abspath(config.file_path))
        file_name = os.path.basename(config.file_path)
        
        # Build WSB XML configuration
        wsb_content = f'''<Configuration>
    <VGpu>{str(config.virtual_gpu).lower()}</VGpu>
    <Networking>{self._bool_to_enable(config.networking)}</Networking>
    <ClipboardRedirection>{self._bool_to_enable(config.clipboard_redirection)}</ClipboardRedirection>
    <PrinterRedirection>{self._bool_to_enable(config.printer_redirection)}</PrinterRedirection>
    <AudioInput>{self._bool_to_enable(config.audio_input)}</AudioInput>
    <VideoInput>{self._bool_to_enable(config.video_input)}</VideoInput>
    <ProtectedClient>{self._bool_to_enable(config.protected_client)}</ProtectedClient>
    <MemoryInMB>{config.memory_in_mb}</MemoryInMB>
    
    <MappedFolders>
        <MappedFolder>
            <HostFolder>{file_dir}</HostFolder>
            <SandboxFolder>C:\\Sample</SandboxFolder>
            <ReadOnly>{str(config.read_only).lower()}</ReadOnly>
        </MappedFolder>
    </MappedFolders>
'''
        
        # Add logon command if auto-execute is enabled
        if config.auto_execute:
            wsb_content += f'''
    <LogonCommand>
        <Command>C:\\Sample\\{file_name}</Command>
    </LogonCommand>
'''
        
        wsb_content += '</Configuration>'
        
        # Save to temp file
        wsb_path = os.path.join(self._wsb_config_dir, "spydermon_sandbox.wsb")
        with open(wsb_path, 'w', encoding='utf-8') as f:
            f.write(wsb_content)
        
        logger.info(f"Created sandbox config at: {wsb_path}")
        return wsb_path
    
    def _bool_to_enable(self, value: bool) -> str:
        """Convert boolean to Enable/Disable string."""
        return "Enable" if value else "Disable"
    
    def run_file(
        self,
        file_path: str,
        networking: bool = False,
        auto_execute: bool = False,
        read_only: bool = True
    ) -> bool:
        """
        Run a file in Windows Sandbox.
        
        Args:
            file_path: Path to the file to analyze
            networking: Enable network access (unsafe for malware)
            auto_execute: Automatically run the file when sandbox starts
            read_only: Mount folder as read-only
        
        Returns:
            True if sandbox was launched successfully
        """
        if not self.is_available:
            logger.error("Windows Sandbox is not available")
            return False
        
        if not os.path.exists(file_path):
            logger.error(f"File not found: {file_path}")
            return False
        
        # Create configuration
        config = SandboxConfig(
            file_path=file_path,
            networking=networking,
            auto_execute=auto_execute,
            read_only=read_only
        )
        
        # Generate WSB file
        wsb_path = self.create_wsb_config(config)
        
        try:
            # Launch Windows Sandbox with config
            # SECURITY FIX: Removed shell=True to prevent command injection
            subprocess.Popen(["WindowsSandbox.exe", wsb_path])
            logger.info(f"Launched Windows Sandbox with file: {file_path}")
            return True
        except Exception as e:
            logger.error(f"Failed to launch sandbox: {e}")
            return False
    
    def run_with_monitoring(
        self,
        file_path: str,
        networking: bool = False
    ) -> bool:
        """
        Run a file in sandbox with Cage monitoring tools copied.
        
        This creates a startup script that:
        1. Copies necessary Cage tools to sandbox
        2. Runs the target file
        3. Collects analysis results
        """
        if not self.is_available:
            return False
        
        # For now, just run with auto-execute
        # In the future, we could copy Cage tools and run them in sandbox
        return self.run_file(file_path, networking=networking, auto_execute=True)
    
    def get_last_config_path(self) -> Optional[str]:
        """Get path to last created WSB config."""
        wsb_path = os.path.join(self._wsb_config_dir, "cage_sandbox.wsb")
        if os.path.exists(wsb_path):
            return wsb_path
        return None


