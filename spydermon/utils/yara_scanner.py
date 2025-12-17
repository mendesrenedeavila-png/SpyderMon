"""
YARA Scanner - Scan files using YARA rules for malware detection
Requires yara-python: pip install yara-python

If yara-python is not installed, this module will still load but scanning will be disabled.
"""

import os
from typing import List, Dict, Optional, Any
from dataclasses import dataclass, field
from loguru import logger

# Try to import yara
try:
    import yara
    HAS_YARA = True
except ImportError:
    HAS_YARA = False
    yara = None


@dataclass
class YaraMatch:
    """Single YARA rule match."""
    rule: str
    namespace: str
    tags: List[str] = field(default_factory=list)
    meta: Dict[str, Any] = field(default_factory=dict)
    strings: List[tuple] = field(default_factory=list)  # (offset, identifier, data)


@dataclass
class YaraScanResult:
    """YARA scan result for a file."""
    file_path: str
    matches: List[YaraMatch] = field(default_factory=list)
    error: Optional[str] = None
    
    @property
    def has_matches(self) -> bool:
        return len(self.matches) > 0
    
    @property
    def match_count(self) -> int:
        return len(self.matches)


class YaraScanner:
    """
    YARA rule scanner for malware detection.
    
    Usage:
        scanner = YaraScanner()
        scanner.add_rules_from_file("rules/malware.yar")
        result = scanner.scan_file("sample.exe")
    """
    
    # Default rules directory
    DEFAULT_RULES_DIR = os.path.join(os.path.expanduser("~"), ".cage", "yara_rules")
    
    def __init__(self):
        self._compiled_rules: List[Any] = []
        self._rule_sources: Dict[str, str] = {}  # name -> source
        os.makedirs(self.DEFAULT_RULES_DIR, exist_ok=True)
        self._create_default_rules()
    
    @property
    def is_available(self) -> bool:
        """Check if YARA is available."""
        return HAS_YARA
    
    def _create_default_rules(self):
        """Create default YARA rules if they don't exist."""
        default_rules_path = os.path.join(self.DEFAULT_RULES_DIR, "default.yar")
        
        if not os.path.exists(default_rules_path):
            default_rules = '''
rule SuspiciousStrings {
    meta:
        description = "Detects suspicious strings in binaries"
        author = "Cage"
        severity = "low"
    strings:
        $cmd1 = "cmd.exe" nocase
        $cmd2 = "powershell" nocase
        $cmd3 = "wscript" nocase
        $net1 = "http://" nocase
        $net2 = "https://" nocase
        $reg1 = "HKEY_" nocase
        $reg2 = "CurrentVersion\\Run" nocase
    condition:
        uint16(0) == 0x5A4D and (any of ($cmd*) or any of ($net*) or any of ($reg*))
}

rule PackedExecutable {
    meta:
        description = "Detects packed or encrypted executables"
        author = "Cage"
        severity = "medium"
    condition:
        uint16(0) == 0x5A4D and
        math.entropy(0, filesize) > 7.0
}

rule ProcessInjection {
    meta:
        description = "Detects process injection techniques"
        author = "Cage"
        severity = "high"
        mitre = "T1055"
    strings:
        $api1 = "VirtualAllocEx" ascii
        $api2 = "WriteProcessMemory" ascii
        $api3 = "CreateRemoteThread" ascii
        $api4 = "NtCreateThreadEx" ascii
        $api5 = "RtlCreateUserThread" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of ($api*)
}

rule Keylogger {
    meta:
        description = "Detects keylogger functionality"
        author = "Cage"
        severity = "high"
    strings:
        $key1 = "GetAsyncKeyState" ascii
        $key2 = "GetKeyboardState" ascii
        $key3 = "SetWindowsHookEx" ascii
        $hook = "WH_KEYBOARD" ascii
    condition:
        uint16(0) == 0x5A4D and (2 of ($key*) or $hook)
}

rule AntiDebug {
    meta:
        description = "Detects anti-debugging techniques"
        author = "Cage"
        severity = "medium"
        mitre = "T1622"
    strings:
        $ad1 = "IsDebuggerPresent" ascii
        $ad2 = "CheckRemoteDebuggerPresent" ascii
        $ad3 = "NtQueryInformationProcess" ascii
        $ad4 = "OutputDebugString" ascii
    condition:
        uint16(0) == 0x5A4D and 2 of them
}

rule Persistence {
    meta:
        description = "Detects persistence mechanisms"
        author = "Cage"
        severity = "high"
        mitre = "T1547"
    strings:
        $run1 = "Software\\Microsoft\\Windows\\CurrentVersion\\Run" nocase
        $run2 = "Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce" nocase
        $svc1 = "CreateServiceA" ascii
        $svc2 = "CreateServiceW" ascii
        $task = "schtasks" nocase
    condition:
        uint16(0) == 0x5A4D and any of them
}
'''
            try:
                with open(default_rules_path, 'w', encoding='utf-8') as f:
                    f.write(default_rules)
                logger.info(f"Created default YARA rules at {default_rules_path}")
            except Exception as e:
                logger.error(f"Could not create default rules: {e}")
    
    def get_rules_dir(self) -> str:
        """Get the rules directory path."""
        return self.DEFAULT_RULES_DIR
    
    def get_available_rules(self) -> List[str]:
        """Get list of available rule files."""
        rules = []
        if os.path.exists(self.DEFAULT_RULES_DIR):
            for f in os.listdir(self.DEFAULT_RULES_DIR):
                if f.endswith(('.yar', '.yara')):
                    rules.append(os.path.join(self.DEFAULT_RULES_DIR, f))
        return rules
    
    def add_rules_from_file(self, file_path: str) -> bool:
        """Compile and add rules from a file."""
        if not HAS_YARA:
            logger.warning("YARA not available")
            return False
        
        try:
            rules = yara.compile(filepath=file_path)
            self._compiled_rules.append(rules)
            logger.info(f"Loaded YARA rules from {file_path}")
            return True
        except yara.Error as e:
            logger.error(f"YARA compilation error: {e}")
            return False
        except Exception as e:
            logger.error(f"Error loading rules: {e}")
            return False
    
    def add_rules_from_string(self, source: str, name: str = "custom") -> bool:
        """Compile and add rules from a string."""
        if not HAS_YARA:
            logger.warning("YARA not available")
            return False
        
        try:
            rules = yara.compile(source=source)
            self._compiled_rules.append(rules)
            self._rule_sources[name] = source
            logger.info(f"Compiled YARA rules: {name}")
            return True
        except yara.Error as e:
            logger.error(f"YARA compilation error: {e}")
            return False
        except Exception as e:
            logger.error(f"Error compiling rules: {e}")
            return False
    
    def load_all_rules(self) -> int:
        """Load all rules from the rules directory."""
        loaded = 0
        for rule_file in self.get_available_rules():
            if self.add_rules_from_file(rule_file):
                loaded += 1
        return loaded
    
    def scan_file(self, file_path: str) -> YaraScanResult:
        """Scan a file with loaded YARA rules."""
        result = YaraScanResult(file_path=file_path)
        
        if not HAS_YARA:
            result.error = "YARA not available. Install with: pip install yara-python"
            return result
        
        if not self._compiled_rules:
            # Try to load default rules
            self.load_all_rules()
            if not self._compiled_rules:
                result.error = "No YARA rules loaded"
                return result
        
        if not os.path.exists(file_path):
            result.error = f"File not found: {file_path}"
            return result
        
        try:
            for rules in self._compiled_rules:
                matches = rules.match(file_path)
                for m in matches:
                    match = YaraMatch(
                        rule=m.rule,
                        namespace=m.namespace,
                        tags=list(m.tags),
                        meta=dict(m.meta),
                        strings=[(s[0], s[1], s[2][:50]) for s in m.strings]  # Limit string data
                    )
                    result.matches.append(match)
        except yara.Error as e:
            result.error = f"YARA scan error: {e}"
        except Exception as e:
            result.error = f"Scan error: {e}"
        
        return result
    
    def scan_data(self, data: bytes) -> YaraScanResult:
        """Scan data in memory with loaded YARA rules."""
        result = YaraScanResult(file_path="<memory>")
        
        if not HAS_YARA:
            result.error = "YARA not available"
            return result
        
        if not self._compiled_rules:
            self.load_all_rules()
            if not self._compiled_rules:
                result.error = "No YARA rules loaded"
                return result
        
        try:
            for rules in self._compiled_rules:
                matches = rules.match(data=data)
                for m in matches:
                    match = YaraMatch(
                        rule=m.rule,
                        namespace=m.namespace,
                        tags=list(m.tags),
                        meta=dict(m.meta),
                        strings=[(s[0], s[1], s[2][:50]) for s in m.strings]
                    )
                    result.matches.append(match)
        except Exception as e:
            result.error = f"Scan error: {e}"
        
        return result
    
    def save_custom_rule(self, name: str, source: str) -> str:
        """Save a custom rule to the rules directory."""
        if not name.endswith(('.yar', '.yara')):
            name = f"{name}.yar"
        
        file_path = os.path.join(self.DEFAULT_RULES_DIR, name)
        
        try:
            with open(file_path, 'w', encoding='utf-8') as f:
                f.write(source)
            return file_path
        except Exception as e:
            raise ValueError(f"Could not save rule: {e}")
    
    def clear_rules(self):
        """Clear all loaded rules."""
        self._compiled_rules.clear()
        self._rule_sources.clear()


