"""
Behavior Analyzer - Detect anomalous process behavior
Compares runtime behavior against expected patterns
"""

from typing import Dict, List, Optional, Set, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import threading
from loguru import logger


class ThreatLevel(Enum):
    """Threat level classification."""
    LOW = "Low"
    MEDIUM = "Medium"
    HIGH = "High"
    CRITICAL = "Critical"


class BehaviorCategory(Enum):
    """Categories of suspicious behavior."""
    PERSISTENCE = "Persistence"
    INJECTION = "Process Injection"
    EVASION = "Defense Evasion"
    CREDENTIAL = "Credential Access"
    DISCOVERY = "Discovery"
    COLLECTION = "Data Collection"
    EXFILTRATION = "Data Exfiltration"
    EXECUTION = "Execution"


@dataclass
class BehaviorIndicator:
    """Indicator of suspicious behavior."""
    timestamp: datetime
    category: BehaviorCategory
    threat_level: ThreatLevel
    title: str
    description: str
    evidence: List[str] = field(default_factory=list)
    mitre_technique: str = ""  # MITRE ATT&CK technique ID
    
    @property
    def is_critical(self) -> bool:
        return self.threat_level == ThreatLevel.CRITICAL
    
    @property
    def is_high(self) -> bool:
        return self.threat_level in [ThreatLevel.HIGH, ThreatLevel.CRITICAL]


@dataclass
class BehaviorProfile:
    """Expected behavior profile for comparison."""
    name: str
    expected_dlls: Set[str] = field(default_factory=set)
    expected_network: Set[str] = field(default_factory=set)
    expected_registry: Set[str] = field(default_factory=set)
    expected_files: Set[str] = field(default_factory=set)
    max_child_processes: int = 5
    max_network_connections: int = 50
    allow_code_injection: bool = False
    allow_persistence: bool = False


# Behavior detection rules
DETECTION_RULES = {
    # Process Injection Indicators
    'injection_virtualalloc': {
        'category': BehaviorCategory.INJECTION,
        'threat': ThreatLevel.HIGH,
        'title': 'Remote Memory Allocation',
        'description': 'Process allocated memory in another process (VirtualAllocEx)',
        'mitre': 'T1055'
    },
    'injection_writeprocess': {
        'category': BehaviorCategory.INJECTION,
        'threat': ThreatLevel.CRITICAL,
        'title': 'Process Memory Writing',
        'description': 'Process wrote to another process memory (WriteProcessMemory)',
        'mitre': 'T1055.001'
    },
    'injection_remotethread': {
        'category': BehaviorCategory.INJECTION,
        'threat': ThreatLevel.CRITICAL,
        'title': 'Remote Thread Creation',
        'description': 'Process created thread in another process (CreateRemoteThread)',
        'mitre': 'T1055.001'
    },
    
    # Persistence Indicators
    'persistence_runkey': {
        'category': BehaviorCategory.PERSISTENCE,
        'threat': ThreatLevel.HIGH,
        'title': 'Run Key Modification',
        'description': 'Process modified Run/RunOnce registry keys',
        'mitre': 'T1547.001'
    },
    'persistence_service': {
        'category': BehaviorCategory.PERSISTENCE,
        'threat': ThreatLevel.HIGH,
        'title': 'Service Creation',
        'description': 'Process created or modified a Windows service',
        'mitre': 'T1543.003'
    },
    'persistence_startup': {
        'category': BehaviorCategory.PERSISTENCE,
        'threat': ThreatLevel.MEDIUM,
        'title': 'Startup Folder Access',
        'description': 'Process accessed Startup folder',
        'mitre': 'T1547.001'
    },
    
    # Evasion Indicators
    'evasion_debugcheck': {
        'category': BehaviorCategory.EVASION,
        'threat': ThreatLevel.MEDIUM,
        'title': 'Debugger Detection',
        'description': 'Process checking for debugger presence',
        'mitre': 'T1622'
    },
    'evasion_rwx': {
        'category': BehaviorCategory.EVASION,
        'threat': ThreatLevel.HIGH,
        'title': 'RWX Memory Region',
        'description': 'Process has Read-Write-Execute memory regions',
        'mitre': 'T1055.012'
    },
    'evasion_tempdll': {
        'category': BehaviorCategory.EVASION,
        'threat': ThreatLevel.HIGH,
        'title': 'DLL from Temp',
        'description': 'Process loaded DLL from temporary directory',
        'mitre': 'T1574.001'
    },
    
    # Discovery Indicators
    'discovery_process': {
        'category': BehaviorCategory.DISCOVERY,
        'threat': ThreatLevel.LOW,
        'title': 'Process Enumeration',
        'description': 'Process enumerated running processes',
        'mitre': 'T1057'
    },
    
    # Execution Indicators
    'execution_spawn_cmd': {
        'category': BehaviorCategory.EXECUTION,
        'threat': ThreatLevel.MEDIUM,
        'title': 'Command Shell Spawned',
        'description': 'Process spawned cmd.exe or powershell.exe',
        'mitre': 'T1059.001'
    },
    
    # Network Indicators
    'network_unusual_port': {
        'category': BehaviorCategory.EXFILTRATION,
        'threat': ThreatLevel.MEDIUM,
        'title': 'Unusual Port',
        'description': 'Network connection on non-standard port',
        'mitre': 'T1571'
    },
}


class BehaviorAnalyzer:
    """
    Analyze process behavior for suspicious patterns.
    
    Detects indicators of compromise based on:
    - API call patterns
    - Registry access patterns
    - Network behavior
    - File system activity
    - Memory patterns
    - Process spawning
    
    Maps detections to MITRE ATT&CK techniques.
    
    Usage:
        analyzer = BehaviorAnalyzer()
        analyzer.analyze_api_call('WriteProcessMemory', ['hProcess=0x1234', ...])
        analyzer.analyze_registry_access('HKCU\\Software\\...\\Run', 'write')
        indicators = analyzer.get_indicators()
    """
    
    def __init__(self):
        self._indicators: List[BehaviorIndicator] = []
        self._seen_rules: Set[str] = set()  # Prevent duplicate detections
        self._lock = threading.Lock()
        self._profile: Optional[BehaviorProfile] = None
        
        # Track specific behaviors
        self._api_calls: Dict[str, int] = {}
        self._registry_access: List[str] = []
        self._network_connections: List[str] = []
        self._spawned_processes: List[str] = []
    
    def set_profile(self, profile: BehaviorProfile):
        """Set expected behavior profile."""
        self._profile = profile
    
    def analyze_api_call(self, function: str, arguments: List[str] = None):
        """Analyze an API call for suspicious behavior."""
        
        # Track call count
        self._api_calls[function] = self._api_calls.get(function, 0) + 1
        
        # Check for injection APIs
        if function == 'VirtualAllocEx':
            self._add_indicator('injection_virtualalloc', arguments)
        elif function == 'WriteProcessMemory':
            self._add_indicator('injection_writeprocess', arguments)
        elif function == 'CreateRemoteThread':
            self._add_indicator('injection_remotethread', arguments)
        
        # Check for evasion APIs
        elif function in ['IsDebuggerPresent', 'CheckRemoteDebuggerPresent', 'NtQueryInformationProcess']:
            self._add_indicator('evasion_debugcheck', [function])
        
        # Check for discovery APIs
        elif function in ['CreateToolhelp32Snapshot', 'Process32First', 'Process32Next']:
            self._add_indicator('discovery_process', [function])
    
    def analyze_registry_access(self, key_path: str, action: str):
        """Analyze registry access for suspicious patterns."""
        
        self._registry_access.append(f"{action}:{key_path}")
        
        # Check for persistence via Run keys
        run_keys = ['\\Run', '\\RunOnce', '\\RunServices']
        if any(k.lower() in key_path.lower() for k in run_keys):
            if action.lower() in ['write', 'set', 'create']:
                self._add_indicator('persistence_runkey', [key_path])
        
        # Check for service modification
        if 'CurrentControlSet\\Services' in key_path:
            if action.lower() in ['write', 'set', 'create']:
                self._add_indicator('persistence_service', [key_path])
    
    def analyze_file_access(self, file_path: str, action: str):
        """Analyze file access for suspicious patterns."""
        
        # Check for Startup folder access
        if 'Startup' in file_path:
            if action.lower() in ['write', 'create']:
                self._add_indicator('persistence_startup', [file_path])
    
    def analyze_network(self, remote_ip: str, remote_port: int):
        """Analyze network connection."""
        
        self._network_connections.append(f"{remote_ip}:{remote_port}")
        
        # Check for unusual ports
        standard_ports = {80, 443, 53, 21, 22, 25, 110, 143, 993, 995, 8080, 8443}
        if remote_port not in standard_ports and remote_port > 1024:
            self._add_indicator('network_unusual_port', [f"{remote_ip}:{remote_port}"])
    
    def analyze_process_spawn(self, process_name: str, command_line: str = ""):
        """Analyze spawned child process."""
        
        self._spawned_processes.append(process_name)
        
        # Check for suspicious child processes
        suspicious_children = ['cmd.exe', 'powershell.exe', 'wscript.exe', 'cscript.exe']
        if process_name.lower() in suspicious_children:
            self._add_indicator('execution_spawn_cmd', [process_name, command_line])
    
    def analyze_memory(self, has_rwx: bool, rwx_count: int = 0):
        """Analyze memory patterns."""
        
        if has_rwx:
            self._add_indicator('evasion_rwx', [f"{rwx_count} RWX regions"])
    
    def analyze_dll(self, dll_path: str, is_temp: bool):
        """Analyze loaded DLL."""
        
        if is_temp:
            self._add_indicator('evasion_tempdll', [dll_path])
    
    def _add_indicator(self, rule_id: str, evidence: List[str] = None):
        """Add a behavior indicator."""
        
        # Prevent duplicates
        if rule_id in self._seen_rules:
            return
        
        rule = DETECTION_RULES.get(rule_id)
        if not rule:
            return
        
        self._seen_rules.add(rule_id)
        
        indicator = BehaviorIndicator(
            timestamp=datetime.now(),
            category=rule['category'],
            threat_level=rule['threat'],
            title=rule['title'],
            description=rule['description'],
            evidence=evidence or [],
            mitre_technique=rule.get('mitre', '')
        )
        
        with self._lock:
            self._indicators.append(indicator)
        
        if indicator.is_high:
            logger.warning(f"High threat detected: {indicator.title}")
    
    def get_indicators(self) -> List[BehaviorIndicator]:
        """Get all behavior indicators."""
        with self._lock:
            return list(self._indicators)
    
    def get_critical_indicators(self) -> List[BehaviorIndicator]:
        """Get only critical/high threat indicators."""
        with self._lock:
            return [i for i in self._indicators if i.is_high]
    
    def get_indicators_by_category(self, category: BehaviorCategory) -> List[BehaviorIndicator]:
        """Get indicators by category."""
        with self._lock:
            return [i for i in self._indicators if i.category == category]
    
    def get_threat_summary(self) -> Dict[str, int]:
        """Get count of indicators by threat level."""
        summary = {level.value: 0 for level in ThreatLevel}
        with self._lock:
            for indicator in self._indicators:
                summary[indicator.threat_level.value] += 1
        return summary
    
    def get_mitre_techniques(self) -> List[str]:
        """Get list of detected MITRE ATT&CK techniques."""
        with self._lock:
            return list(set(i.mitre_technique for i in self._indicators if i.mitre_technique))
    
    def get_risk_score(self) -> int:
        """Calculate overall risk score (0-100)."""
        score = 0
        weights = {
            ThreatLevel.LOW: 5,
            ThreatLevel.MEDIUM: 15,
            ThreatLevel.HIGH: 30,
            ThreatLevel.CRITICAL: 50
        }
        
        with self._lock:
            for indicator in self._indicators:
                score += weights.get(indicator.threat_level, 0)
        
        return min(score, 100)
    
    def clear(self):
        """Clear all indicators."""
        with self._lock:
            self._indicators.clear()
            self._seen_rules.clear()
            self._api_calls.clear()
            self._registry_access.clear()
            self._network_connections.clear()
            self._spawned_processes.clear()


