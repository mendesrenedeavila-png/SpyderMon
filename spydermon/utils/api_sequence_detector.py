"""
API Sequence Detector - Detect suspicious API call patterns
Identifies malware behavior based on API sequences
"""

from typing import List, Dict, Set, Tuple
from dataclasses import dataclass


@dataclass
class APIPattern:
    """Detected API pattern."""
    name: str
    category: str  # "injection", "persistence", "evasion", etc.
    severity: str  # "critical", "high", "medium", "low"
    matched_apis: List[str]
    description: str


class APISequenceDetector:
    """
    Detect suspicious API call sequences in imports.
    
    Identifies patterns commonly used by malware for:
    - Process injection
    - Code injection
    - Persistence mechanisms
    - Anti-debugging/Anti-VM
    - Credential theft
    - Keylogging
    - Network communication
    """
    
    # API patterns to detect
    PATTERNS = {
        # Process Injection
        "process_injection_classic": {
            "name": "Classic Process Injection",
            "category": "injection",
            "severity": "critical",
            "required": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
            "description": "Classic remote thread injection technique"
        },
        "process_hollowing": {
            "name": "Process Hollowing",
            "category": "injection",
            "severity": "critical",
            "required": ["CreateProcess", "NtUnmapViewOfSection", "VirtualAllocEx", "WriteProcessMemory"],
            "any_of": ["ResumeThread", "SetThreadContext"],
            "description": "Process hollowing / RunPE technique"
        },
        "dll_injection": {
            "name": "DLL Injection",
            "category": "injection",
            "severity": "high",
            "required": ["OpenProcess", "VirtualAllocEx", "WriteProcessMemory"],
            "any_of": ["LoadLibrary", "LoadLibraryA", "LoadLibraryW", "LdrLoadDll"],
            "description": "DLL injection via LoadLibrary"
        },
        "apc_injection": {
            "name": "APC Injection",
            "category": "injection",
            "severity": "critical",
            "required": ["OpenThread", "QueueUserAPC"],
            "any_of": ["VirtualAllocEx", "WriteProcessMemory"],
            "description": "Asynchronous Procedure Call injection"
        },
        
        # Persistence
        "registry_persistence": {
            "name": "Registry Persistence",
            "category": "persistence",
            "severity": "high",
            "required": ["RegOpenKey", "RegSetValue"],
            "any_of": ["RegOpenKeyEx", "RegOpenKeyExA", "RegOpenKeyExW", 
                      "RegSetValueEx", "RegSetValueExA", "RegSetValueExW"],
            "description": "Registry modification for persistence"
        },
        "service_persistence": {
            "name": "Service Installation",
            "category": "persistence",
            "severity": "high",
            "required": ["OpenSCManager", "CreateService"],
            "description": "Installing as Windows service"
        },
        "scheduled_task": {
            "name": "Scheduled Task",
            "category": "persistence",
            "severity": "medium",
            "any_of": ["ITaskScheduler", "ITaskService", "schtasks"],
            "description": "Scheduled task creation"
        },
        
        # Anti-Analysis
        "anti_debug": {
            "name": "Anti-Debugging",
            "category": "evasion",
            "severity": "medium",
            "any_of": ["IsDebuggerPresent", "CheckRemoteDebuggerPresent", 
                      "NtQueryInformationProcess", "OutputDebugString"],
            "description": "Debugger detection techniques"
        },
        "anti_vm": {
            "name": "Anti-VM",
            "category": "evasion",
            "severity": "medium",
            "any_of": ["GetSystemFirmwareTable", "EnumSystemFirmwareTables",
                      "CPUID", "__cpuid"],
            "description": "Virtual machine detection"
        },
        "timing_check": {
            "name": "Timing-based Anti-Analysis",
            "category": "evasion",
            "severity": "low",
            "required": ["GetTickCount", "QueryPerformanceCounter"],
            "description": "Timing-based analysis detection"
        },
        
        # Credential Theft
        "credential_dump": {
            "name": "Credential Dumping",
            "category": "credential_theft",
            "severity": "critical",
            "any_of": ["CredEnumerate", "CryptUnprotectData", "LsaRetrievePrivateData",
                      "SamConnect", "SamGetMembersInGroup"],
            "description": "Credential harvesting APIs"
        },
        "browser_credential": {
            "name": "Browser Credential Theft",
            "category": "credential_theft",
            "severity": "high",
            "any_of": ["CryptUnprotectData", "sqlite3"],
            "description": "Browser password extraction"
        },
        
        # Keylogging
        "keylogger": {
            "name": "Keylogger",
            "category": "spyware",
            "severity": "high",
            "any_of": ["SetWindowsHookEx", "GetAsyncKeyState", "GetKeyState",
                      "SetWindowsHookExA", "SetWindowsHookExW"],
            "description": "Keyboard hooking/logging"
        },
        "clipboard_monitor": {
            "name": "Clipboard Monitoring",
            "category": "spyware",
            "severity": "medium",
            "any_of": ["GetClipboardData", "SetClipboardViewer", "AddClipboardFormatListener"],
            "description": "Clipboard access/monitoring"
        },
        
        # Network
        "raw_socket": {
            "name": "Raw Socket",
            "category": "network",
            "severity": "medium",
            "required": ["socket", "WSASocket"],
            "any_of": ["SOCK_RAW", "WSAIoctl"],
            "description": "Raw socket creation"
        },
        "download_execute": {
            "name": "Download & Execute",
            "category": "network",
            "severity": "high",
            "any_of": ["URLDownloadToFile", "URLDownloadToFileA", "URLDownloadToFileW",
                      "InternetOpen", "InternetOpenUrl", "WinHttpOpen"],
            "description": "File download capabilities"
        },
        
        # File Operations
        "file_encryption": {
            "name": "File Encryption",
            "category": "ransomware",
            "severity": "critical",
            "required": ["FindFirstFile", "CryptEncrypt"],
            "any_of": ["CryptGenKey", "CryptImportKey", "CryptAcquireContext"],
            "description": "File enumeration with encryption"
        }
    }
    
    def __init__(self):
        pass
    
    def analyze_imports(self, imports: List[str]) -> List[APIPattern]:
        """
        Analyze import list for suspicious patterns.
        
        Args:
            imports: List of imported API names
        
        Returns:
            List of detected patterns
        """
        results = []
        import_set = set(imports)
        
        for pattern_id, pattern_def in self.PATTERNS.items():
            if self._match_pattern(import_set, pattern_def):
                matched = self._get_matched_apis(import_set, pattern_def)
                results.append(APIPattern(
                    name=pattern_def["name"],
                    category=pattern_def["category"],
                    severity=pattern_def["severity"],
                    matched_apis=matched,
                    description=pattern_def["description"]
                ))
        
        # Sort by severity
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        results.sort(key=lambda p: severity_order.get(p.severity, 4))
        
        return results
    
    def _match_pattern(self, imports: Set[str], pattern: Dict) -> bool:
        """Check if pattern matches the imports."""
        # Check required APIs (all must be present)
        required = pattern.get("required", [])
        for api in required:
            if not self._api_present(imports, api):
                return False
        
        # Check any_of APIs (at least one must be present if specified)
        any_of = pattern.get("any_of", [])
        if any_of:
            if not any(self._api_present(imports, api) for api in any_of):
                return False
        
        return bool(required or any_of)
    
    def _api_present(self, imports: Set[str], api: str) -> bool:
        """Check if API is present (case-insensitive partial match)."""
        api_lower = api.lower()
        return any(api_lower in imp.lower() for imp in imports)
    
    def _get_matched_apis(self, imports: Set[str], pattern: Dict) -> List[str]:
        """Get list of matched APIs from the pattern."""
        matched = []
        all_apis = pattern.get("required", []) + pattern.get("any_of", [])
        
        for api in all_apis:
            for imp in imports:
                if api.lower() in imp.lower():
                    matched.append(imp)
                    break
        
        return matched
    
    def get_risk_score(self, patterns: List[APIPattern]) -> int:
        """Calculate risk score based on detected patterns (0-100)."""
        if not patterns:
            return 0
        
        severity_scores = {"critical": 30, "high": 20, "medium": 10, "low": 5}
        
        score = 0
        for pattern in patterns:
            score += severity_scores.get(pattern.severity, 0)
        
        return min(100, score)
    
    def get_categories(self, patterns: List[APIPattern]) -> Dict[str, List[str]]:
        """Group detected patterns by category."""
        categories = {}
        for pattern in patterns:
            if pattern.category not in categories:
                categories[pattern.category] = []
            categories[pattern.category].append(pattern.name)
        return categories


