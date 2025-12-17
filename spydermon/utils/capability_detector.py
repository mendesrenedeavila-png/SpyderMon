"""
CAPA-like Capability Detection - Detect malware capabilities based on API patterns
Inspired by FireEye CAPA but implemented independently
"""

from typing import List, Dict, Set, Optional
from dataclasses import dataclass


@dataclass
class Capability:
    """Detected capability."""
    name: str
    namespace: str  # attack/behavior/host-interaction/etc
    scope: str  # file, function, basic block
    matches: List[str]  # matching indicators
    description: str
    mbc: str = ""  # Malware Behavior Catalog reference


class CapabilityDetector:
    """
    Detect malware capabilities based on import patterns.
    
    Capabilities are organized by MBC (Malware Behavior Catalog):
    - anti-analysis: Detect/evade analysis tools
    - collection: Collect data from victim
    - command-and-control: C2 communication
    - credential-access: Steal credentials
    - defense-evasion: Evade defenses
    - discovery: Discover system info
    - execution: Execute code
    - exfiltration: Exfiltrate data
    - impact: Cause damage
    - lateral-movement: Move through network
    - persistence: Maintain presence
    - privilege-escalation: Elevate privileges
    """
    
    # Capability definitions
    CAPABILITIES = {
        # Anti-Analysis
        "anti-analysis/anti-debugging/debugger-detection": {
            "name": "Detect Debugger",
            "namespace": "anti-analysis",
            "description": "Detect if running under debugger",
            "mbc": "B0001",
            "apis": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", 
                    "NtQueryInformationProcess", "OutputDebugString"]
        },
        "anti-analysis/anti-vm/vm-detection": {
            "name": "Detect Virtual Machine",
            "namespace": "anti-analysis",
            "description": "Detect if running in VM",
            "mbc": "B0009",
            "apis": ["GetSystemFirmwareTable", "EnumSystemFirmwareTables",
                    "CPUID"]
        },
        "anti-analysis/anti-analysis/timing-check": {
            "name": "Timing-based Detection",
            "namespace": "anti-analysis",
            "description": "Use timing to detect analysis",
            "mbc": "B0003",
            "apis": ["GetTickCount", "QueryPerformanceCounter", "timeGetTime"]
        },
        
        # Collection
        "collection/keylogger": {
            "name": "Keylogger",
            "namespace": "collection",
            "description": "Log keystrokes",
            "mbc": "F0002",
            "apis": ["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState",
                    "GetKeyboardState", "RegisterRawInputDevices"]
        },
        "collection/screen-capture": {
            "name": "Screen Capture",
            "namespace": "collection",
            "description": "Capture screen content",
            "mbc": "E1113",
            "apis": ["BitBlt", "GetDC", "CreateCompatibleDC", 
                    "CreateCompatibleBitmap", "GetWindowDC"]
        },
        "collection/clipboard": {
            "name": "Access Clipboard",
            "namespace": "collection",
            "description": "Access clipboard data",
            "mbc": "E1142",
            "apis": ["GetClipboardData", "OpenClipboard", "SetClipboardViewer",
                    "AddClipboardFormatListener"]
        },
        
        # C2
        "command-and-control/http-communication": {
            "name": "HTTP C2",
            "namespace": "command-and-control",
            "description": "Communicate via HTTP",
            "mbc": "C0002",
            "apis": ["InternetOpen", "InternetOpenUrl", "HttpOpenRequest",
                    "WinHttpOpen", "WinHttpConnect", "URLDownloadToFile"]
        },
        "command-and-control/socket-communication": {
            "name": "Socket C2",
            "namespace": "command-and-control",
            "description": "Raw socket communication",
            "mbc": "C0001",
            "apis": ["socket", "connect", "send", "recv", "WSASocket",
                    "WSAConnect", "WSASend", "WSARecv"]
        },
        
        # Credential Access
        "credential-access/credentials-from-browser": {
            "name": "Browser Credential Theft",
            "namespace": "credential-access",
            "description": "Steal browser credentials",
            "mbc": "E1138",
            "apis": ["CryptUnprotectData", "sqlite3_open", "sqlite3_exec"]
        },
        "credential-access/credentials-from-lsass": {
            "name": "LSASS Credential Dumping",
            "namespace": "credential-access",
            "description": "Dump credentials from LSASS",
            "mbc": "E1003",
            "apis": ["LsaRetrievePrivateData", "SamConnect", 
                    "MiniDumpWriteDump", "OpenProcess"]
        },
        
        # Defense Evasion
        "defense-evasion/process-injection/classic-injection": {
            "name": "Process Injection",
            "namespace": "defense-evasion",
            "description": "Inject code into process",
            "mbc": "E1055",
            "apis": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory",
                    "CreateRemoteThread", "NtCreateThreadEx"]
        },
        "defense-evasion/process-injection/process-hollowing": {
            "name": "Process Hollowing",
            "namespace": "defense-evasion",
            "description": "Hollow out legitimate process",
            "mbc": "E1055.012",
            "apis": ["CreateProcess", "NtUnmapViewOfSection", "VirtualAllocEx",
                    "WriteProcessMemory", "SetThreadContext", "ResumeThread"]
        },
        "defense-evasion/disable-security": {
            "name": "Disable Security Tools",
            "namespace": "defense-evasion",
            "description": "Disable AV/security software",
            "mbc": "F0004",
            "apis": ["OpenService", "ControlService", "DeleteService"]
        },
        
        # Discovery
        "discovery/file-enumeration": {
            "name": "File Enumeration",
            "namespace": "discovery",
            "description": "Enumerate files on system",
            "mbc": "E1083",
            "apis": ["FindFirstFile", "FindNextFile", "GetFileAttributes"]
        },
        "discovery/process-enumeration": {
            "name": "Process Enumeration",
            "namespace": "discovery",
            "description": "Enumerate running processes",
            "mbc": "E1057",
            "apis": ["CreateToolhelp32Snapshot", "Process32First", 
                    "Process32Next", "EnumProcesses"]
        },
        "discovery/registry-enumeration": {
            "name": "Registry Enumeration",
            "namespace": "discovery",
            "description": "Query registry",
            "mbc": "E1012",
            "apis": ["RegOpenKey", "RegQueryValue", "RegEnumKey"]
        },
        
        # Execution
        "execution/command-execution": {
            "name": "Command Execution",
            "namespace": "execution",
            "description": "Execute system commands",
            "mbc": "B0047",
            "apis": ["CreateProcess", "ShellExecute", "WinExec",
                    "system", "popen"]
        },
        "execution/dll-loading": {
            "name": "Dynamic DLL Loading",
            "namespace": "execution",
            "description": "Load DLLs dynamically",
            "mbc": "E1129",
            "apis": ["LoadLibrary", "GetProcAddress", "LdrLoadDll"]
        },
        
        # Persistence
        "persistence/registry-run-keys": {
            "name": "Registry Run Keys",
            "namespace": "persistence",
            "description": "Persist via registry run keys",
            "mbc": "F0012",
            "apis": ["RegSetValue", "RegSetValueEx", "RegCreateKey"]
        },
        "persistence/scheduled-task": {
            "name": "Scheduled Task",
            "namespace": "persistence",
            "description": "Create scheduled task",
            "mbc": "F0013",
            "apis": ["ITaskScheduler", "ITaskService", "RegisterTaskDefinition"]
        },
        "persistence/windows-service": {
            "name": "Windows Service",
            "namespace": "persistence",
            "description": "Install as Windows service",
            "mbc": "E1543",
            "apis": ["CreateService", "StartService", "OpenSCManager"]
        },
        
        # Impact
        "impact/encrypt-files": {
            "name": "Encrypt Files",
            "namespace": "impact",
            "description": "Encrypt files (ransomware)",
            "mbc": "E1486",
            "apis": ["CryptEncrypt", "CryptGenKey", "FindFirstFile",
                    "CryptAcquireContext"]
        },
        "impact/wipe-files": {
            "name": "Wipe Files",
            "namespace": "impact",
            "description": "Delete/wipe files",
            "mbc": "E1485",
            "apis": ["DeleteFile", "SHFileOperation", "MoveFileEx"]
        }
    }
    
    def __init__(self):
        pass
    
    def detect_capabilities(self, imports: List[str]) -> List[Capability]:
        """
        Detect capabilities based on imports.
        
        Args:
            imports: List of imported API names
        
        Returns:
            List of detected capabilities
        """
        import_set = set(imp.lower() for imp in imports)
        capabilities = []
        
        for cap_id, cap_def in self.CAPABILITIES.items():
            matches = self._find_matches(import_set, cap_def["apis"])
            
            if matches:
                capabilities.append(Capability(
                    name=cap_def["name"],
                    namespace=cap_def["namespace"],
                    scope="file",
                    matches=matches,
                    description=cap_def["description"],
                    mbc=cap_def.get("mbc", "")
                ))
        
        return capabilities
    
    def _find_matches(self, imports: Set[str], apis: List[str]) -> List[str]:
        """Find matching APIs in imports."""
        matches = []
        for api in apis:
            api_lower = api.lower()
            for imp in imports:
                if api_lower in imp.lower():
                    matches.append(imp)
                    break
        return matches
    
    def get_summary(self, capabilities: List[Capability]) -> Dict[str, List[str]]:
        """Get capabilities grouped by namespace."""
        summary = {}
        for cap in capabilities:
            if cap.namespace not in summary:
                summary[cap.namespace] = []
            summary[cap.namespace].append(cap.name)
        return summary
    
    def get_attack_techniques(self, capabilities: List[Capability]) -> List[str]:
        """Get MITRE ATT&CK-like techniques detected."""
        return [f"{cap.mbc}: {cap.name}" for cap in capabilities if cap.mbc]


