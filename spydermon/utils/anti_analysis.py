"""
Anti-Analysis Detector - Detect anti-debugging and anti-VM techniques
Identifies evasion mechanisms used by malware to avoid analysis
"""

from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import re
from loguru import logger

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


class TechniqueCategory(Enum):
    """Categories of anti-analysis techniques."""
    ANTI_DEBUG = "Anti-Debugging"
    ANTI_VM = "Anti-VM"
    ANTI_SANDBOX = "Anti-Sandbox"
    ANTI_DISASM = "Anti-Disassembly"
    TIMING = "Timing Check"
    ENVIRONMENT = "Environment Check"


class MITRETechnique(Enum):
    """MITRE ATT&CK technique mappings."""
    T1622 = "T1622 - Debugger Evasion"
    T1497_001 = "T1497.001 - System Checks"
    T1497_002 = "T1497.002 - User Activity Based Checks"
    T1497_003 = "T1497.003 - Time Based Evasion"
    T1027 = "T1027 - Obfuscated Files or Information"
    T1480 = "T1480 - Execution Guardrails"


@dataclass
class DetectedTechnique:
    """A detected anti-analysis technique."""
    name: str
    category: TechniqueCategory
    mitre: Optional[MITRETechnique]
    description: str
    location: str  # Where it was found (import, string, code pattern)
    confidence: float  # 0.0 to 1.0
    details: Dict = field(default_factory=dict)
    bypass_hint: str = ""
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def severity(self) -> str:
        """Get severity based on confidence."""
        if self.confidence >= 0.8:
            return "High"
        elif self.confidence >= 0.5:
            return "Medium"
        return "Low"
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "category": self.category.value,
            "mitre": self.mitre.value if self.mitre else None,
            "description": self.description,
            "location": self.location,
            "confidence": self.confidence,
            "severity": self.severity,
            "bypass_hint": self.bypass_hint
        }


@dataclass
class AntiAnalysisReport:
    """Complete anti-analysis detection report."""
    techniques: List[DetectedTechnique]
    risk_score: float  # 0-100
    summary: str
    recommendations: List[str]
    mitre_techniques: List[str]
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def has_anti_debug(self) -> bool:
        return any(t.category == TechniqueCategory.ANTI_DEBUG for t in self.techniques)
    
    @property
    def has_anti_vm(self) -> bool:
        return any(t.category == TechniqueCategory.ANTI_VM for t in self.techniques)
    
    def to_dict(self) -> dict:
        return {
            "risk_score": self.risk_score,
            "summary": self.summary,
            "techniques": [t.to_dict() for t in self.techniques],
            "recommendations": self.recommendations,
            "mitre_techniques": self.mitre_techniques
        }


# =============================================================================
# DETECTION SIGNATURES
# =============================================================================

# Anti-Debug API imports
ANTI_DEBUG_APIS = {
    # Direct detection
    "IsDebuggerPresent": {
        "description": "Checks if process is being debugged",
        "bypass": "Patch PEB.BeingDebugged to 0 or hook API to return 0",
        "confidence": 0.9
    },
    "CheckRemoteDebuggerPresent": {
        "description": "Checks for remote debugger attachment",
        "bypass": "Hook API to return FALSE",
        "confidence": 0.9
    },
    "NtQueryInformationProcess": {
        "description": "Can query ProcessDebugPort, ProcessDebugFlags, ProcessDebugObjectHandle",
        "bypass": "Hook to return clean values for debug queries",
        "confidence": 0.7
    },
    "NtQuerySystemInformation": {
        "description": "Can detect kernel debugger (SystemKernelDebuggerInformation)",
        "bypass": "Hook to hide debugger information",
        "confidence": 0.6
    },
    "NtSetInformationThread": {
        "description": "ThreadHideFromDebugger - hides thread from debugger",
        "bypass": "Prevent ThreadHideFromDebugger from being set",
        "confidence": 0.85
    },
    "NtClose": {
        "description": "Invalid handle check - triggers exception under debugger",
        "bypass": "Handle the exception or patch the check",
        "confidence": 0.5
    },
    "CloseHandle": {
        "description": "Invalid handle exception trick",
        "bypass": "Similar to NtClose bypass",
        "confidence": 0.4
    },
    "OutputDebugStringA": {
        "description": "Error code check after OutputDebugString",
        "bypass": "Ensure GetLastError returns expected value",
        "confidence": 0.5
    },
    "OutputDebugStringW": {
        "description": "Error code check after OutputDebugString",
        "bypass": "Ensure GetLastError returns expected value",
        "confidence": 0.5
    },
    # Timing
    "GetTickCount": {
        "description": "Timing check to detect single-stepping",
        "bypass": "Hook to return consistent values",
        "confidence": 0.4
    },
    "GetTickCount64": {
        "description": "64-bit timing check",
        "bypass": "Hook to return consistent values",
        "confidence": 0.4
    },
    "QueryPerformanceCounter": {
        "description": "High-resolution timing check",
        "bypass": "Hook to return expected deltas",
        "confidence": 0.5
    },
    "QueryPerformanceFrequency": {
        "description": "Used with QueryPerformanceCounter",
        "bypass": "Part of timing check bypass",
        "confidence": 0.3
    },
    # Exception-based
    "SetUnhandledExceptionFilter": {
        "description": "Exception filter manipulation",
        "bypass": "Allow exceptions to reach the filter",
        "confidence": 0.4
    },
    "RaiseException": {
        "description": "Can be used for anti-debug via exception handling",
        "bypass": "Handle raised exceptions appropriately",
        "confidence": 0.3
    },
    # Hardware breakpoint detection
    "GetThreadContext": {
        "description": "Can read DR registers to detect hardware breakpoints",
        "bypass": "Clear DR registers before returning context",
        "confidence": 0.6
    },
    "SetThreadContext": {
        "description": "Can manipulate debug registers",
        "bypass": "Monitor and restore DR registers",
        "confidence": 0.5
    },
    "NtGetContextThread": {
        "description": "Native API to get thread context including DR registers",
        "bypass": "Hook to return clean DR registers",
        "confidence": 0.6
    },
}

# Anti-VM API imports
ANTI_VM_APIS = {
    # Registry access (for VM detection)
    "RegOpenKeyExA": {
        "description": "May check for VM-related registry keys",
        "confidence": 0.2
    },
    "RegOpenKeyExW": {
        "description": "May check for VM-related registry keys",
        "confidence": 0.2
    },
    "RegQueryValueExA": {
        "description": "May query VM-related registry values",
        "confidence": 0.2
    },
    "RegQueryValueExW": {
        "description": "May query VM-related registry values",
        "confidence": 0.2
    },
    # Process enumeration
    "CreateToolhelp32Snapshot": {
        "description": "Can enumerate processes to find VM tools",
        "confidence": 0.4
    },
    "Process32First": {
        "description": "Process enumeration for VM tool detection",
        "confidence": 0.3
    },
    "Process32Next": {
        "description": "Process enumeration continuation",
        "confidence": 0.3
    },
    "EnumProcesses": {
        "description": "Alternative process enumeration",
        "confidence": 0.3
    },
    # File system checks
    "GetFileAttributesA": {
        "description": "May check for VM-related files",
        "confidence": 0.2
    },
    "GetFileAttributesW": {
        "description": "May check for VM-related files",
        "confidence": 0.2
    },
    # Device checks
    "SetupDiGetClassDevsA": {
        "description": "Device enumeration for VM detection",
        "confidence": 0.4
    },
    "SetupDiEnumDeviceInfo": {
        "description": "Device enumeration continuation",
        "confidence": 0.3
    },
    # WMI
    "CoCreateInstance": {
        "description": "May be used for WMI queries to detect VM",
        "confidence": 0.2
    },
    # CPU info
    "__cpuid": {
        "description": "CPUID instruction can reveal hypervisor",
        "confidence": 0.6
    },
}

# Suspicious string patterns
ANTI_DEBUG_STRINGS = [
    (r"IsDebuggerPresent", 0.8, "Direct API name in strings"),
    (r"CheckRemoteDebugger", 0.8, "Remote debugger check"),
    (r"NtQueryInformationProcess", 0.7, "Native debug query"),
    (r"ProcessDebugPort", 0.9, "Debug port check"),
    (r"ProcessDebugFlags", 0.9, "Debug flags check"),
    (r"ProcessDebugObjectHandle", 0.9, "Debug object handle check"),
    (r"ThreadHideFromDebugger", 0.85, "Thread hiding technique"),
    (r"OllyDbg", 0.9, "OllyDbg detection"),
    (r"x64dbg", 0.9, "x64dbg detection"),
    (r"x32dbg", 0.9, "x32dbg detection"),
    (r"IDA Pro", 0.85, "IDA detection"),
    (r"Immunity", 0.7, "Immunity debugger detection"),
    (r"WinDbg", 0.8, "WinDbg detection"),
    (r"SoftICE", 0.8, "SoftICE detection"),
    (r"Syser", 0.7, "Syser debugger detection"),
    (r"dbghelp", 0.5, "Debug helper library"),
    (r"SOFTICE", 0.8, "SoftICE variant"),
    (r"NTICE", 0.8, "NTICE detection"),
    (r"BeingDebugged", 0.9, "PEB flag check"),
    (r"NtGlobalFlag", 0.85, "NtGlobalFlag check"),
    (r"HeapFlags", 0.7, "Heap flag check"),
]

ANTI_VM_STRINGS = [
    # VMware
    (r"VMware", 0.9, "VMware detection string"),
    (r"vmtoolsd", 0.95, "VMware tools process"),
    (r"vmwaretray", 0.95, "VMware tray process"),
    (r"vmwareuser", 0.95, "VMware user process"),
    (r"vmhgfs", 0.9, "VMware file system driver"),
    (r"vmmouse", 0.9, "VMware mouse driver"),
    (r"vmci", 0.8, "VMware communication interface"),
    (r"vmusbmouse", 0.9, "VMware USB mouse"),
    (r"vmx_svga", 0.9, "VMware SVGA driver"),
    (r"vmxnet", 0.9, "VMware network driver"),
    # VirtualBox
    (r"VirtualBox", 0.9, "VirtualBox detection"),
    (r"VBoxService", 0.95, "VirtualBox service"),
    (r"VBoxTray", 0.95, "VirtualBox tray"),
    (r"VBoxMouse", 0.9, "VirtualBox mouse driver"),
    (r"VBoxGuest", 0.9, "VirtualBox guest additions"),
    (r"VBoxSF", 0.9, "VirtualBox shared folders"),
    (r"vboxhook", 0.85, "VirtualBox hook DLL"),
    (r"VBOX HARDDISK", 0.95, "VirtualBox disk ID"),
    (r"VBOX CD-ROM", 0.9, "VirtualBox CD-ROM"),
    # Hyper-V
    (r"Hyper-V", 0.85, "Hyper-V detection"),
    (r"vmicheartbeat", 0.8, "Hyper-V heartbeat service"),
    (r"vmicshutdown", 0.8, "Hyper-V shutdown service"),
    # QEMU
    (r"QEMU", 0.9, "QEMU detection"),
    (r"qemu-ga", 0.9, "QEMU guest agent"),
    (r"BOCHS", 0.85, "BOCHS emulator"),
    # Parallels
    (r"Parallels", 0.85, "Parallels detection"),
    (r"prl_tools", 0.9, "Parallels tools"),
    # Xen
    (r"Xen", 0.7, "Xen detection"),
    (r"xenservice", 0.85, "Xen service"),
    # Generic
    (r"HARDWARE\\ACPI\\DSDT\\VBOX", 0.95, "VBox ACPI registry"),
    (r"HARDWARE\\ACPI\\DSDT\\VMWARE", 0.95, "VMware ACPI registry"),
    (r"SOFTWARE\\Oracle\\VirtualBox", 0.95, "VirtualBox software key"),
    (r"SOFTWARE\\VMware, Inc.", 0.95, "VMware software key"),
    (r"SYSTEM\\CurrentControlSet\\Enum\\IDE", 0.4, "IDE enumeration check"),
    (r"SYSTEM\\CurrentControlSet\\Enum\\SCSI", 0.4, "SCSI enumeration check"),
]

ANTI_SANDBOX_STRINGS = [
    (r"SbieDll", 0.95, "Sandboxie DLL"),
    (r"Sandboxie", 0.9, "Sandboxie detection"),
    (r"SandboxieRpcSs", 0.9, "Sandboxie RPC service"),
    (r"cuckoomon", 0.95, "Cuckoo sandbox monitor"),
    (r"cuckoo", 0.7, "Cuckoo sandbox"),
    (r"sample", 0.3, "Generic sample filename check"),
    (r"malware", 0.4, "Malware filename check"),
    (r"virus", 0.3, "Virus filename check"),
    (r"sandbox", 0.6, "Generic sandbox check"),
    (r"analysis", 0.4, "Analysis environment check"),
    (r"Wireshark", 0.6, "Wireshark detection"),
    (r"Fiddler", 0.6, "Fiddler proxy detection"),
    (r"ProcessHacker", 0.7, "Process Hacker detection"),
    (r"procmon", 0.7, "Process Monitor detection"),
    (r"procexp", 0.7, "Process Explorer detection"),
    (r"Regshot", 0.7, "Regshot detection"),
    (r"autoruns", 0.5, "Autoruns detection"),
]

# MAC address prefixes for VM vendors
VM_MAC_PREFIXES = [
    ("00:0C:29", "VMware"),
    ("00:50:56", "VMware"),
    ("00:05:69", "VMware"),
    ("08:00:27", "VirtualBox"),
    ("00:1C:42", "Parallels"),
    ("00:16:3E", "Xen"),
    ("00:15:5D", "Hyper-V"),
]

# CPUID checks
CPUID_CHECKS = {
    "hypervisor_bit": "CPUID leaf 1, ECX bit 31 indicates hypervisor presence",
    "hypervisor_vendor": "CPUID leaf 0x40000000 returns hypervisor vendor string",
}


class AntiAnalysisDetector:
    """
    Detect anti-debugging and anti-VM techniques in PE files.
    
    Analyzes:
    - Import table for suspicious APIs
    - String table for detection patterns
    - Code patterns for known techniques
    
    Maps findings to MITRE ATT&CK framework.
    
    Usage:
        detector = AntiAnalysisDetector()
        report = detector.analyze("suspicious.exe")
        if report.has_anti_debug:
            print("Anti-debug techniques detected!")
        for technique in report.techniques:
            print(f"{technique.name}: {technique.description}")
    """
    
    def __init__(self):
        self._custom_patterns: List[Tuple[str, float, str]] = []
    
    @property
    def available(self) -> bool:
        """Check if pefile is available."""
        return HAS_PEFILE
    
    def add_custom_pattern(self, pattern: str, confidence: float, description: str):
        """Add custom detection pattern."""
        self._custom_patterns.append((pattern, confidence, description))
    
    def analyze(self, file_path: str) -> AntiAnalysisReport:
        """
        Analyze a PE file for anti-analysis techniques.
        
        Args:
            file_path: Path to the PE file
            
        Returns:
            AntiAnalysisReport with all findings
        """
        techniques: List[DetectedTechnique] = []
        
        if not HAS_PEFILE:
            return AntiAnalysisReport(
                techniques=[],
                risk_score=0,
                summary="pefile not available",
                recommendations=["Install pefile: pip install pefile"],
                mitre_techniques=[]
            )
        
        try:
            pe = pefile.PE(file_path, fast_load=True)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT'],
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']
            ])
        except Exception as e:
            logger.error(f"Failed to parse PE: {e}")
            return AntiAnalysisReport(
                techniques=[],
                risk_score=0,
                summary=f"Parse error: {str(e)}",
                recommendations=[],
                mitre_techniques=[]
            )
        
        try:
            # Analyze imports
            techniques.extend(self._analyze_imports(pe))
            
            # Analyze strings
            techniques.extend(self._analyze_strings(pe))
            
            # Generate report
            return self._generate_report(techniques)
            
        finally:
            pe.close()
    
    def analyze_strings_only(self, strings: List[str]) -> AntiAnalysisReport:
        """Analyze a list of strings for anti-analysis indicators."""
        techniques = []
        
        for s in strings:
            techniques.extend(self._check_string_patterns(s, "memory"))
        
        return self._generate_report(techniques)
    
    def analyze_imports_list(self, imports: List[str]) -> AntiAnalysisReport:
        """Analyze a list of import names."""
        techniques = []
        
        for imp in imports:
            # Check anti-debug APIs
            if imp in ANTI_DEBUG_APIS:
                info = ANTI_DEBUG_APIS[imp]
                techniques.append(DetectedTechnique(
                    name=imp,
                    category=TechniqueCategory.ANTI_DEBUG,
                    mitre=MITRETechnique.T1622,
                    description=info["description"],
                    location="import",
                    confidence=info["confidence"],
                    bypass_hint=info.get("bypass", "")
                ))
            
            # Check anti-VM APIs
            if imp in ANTI_VM_APIS:
                info = ANTI_VM_APIS[imp]
                techniques.append(DetectedTechnique(
                    name=imp,
                    category=TechniqueCategory.ANTI_VM,
                    mitre=MITRETechnique.T1497_001,
                    description=info["description"],
                    location="import",
                    confidence=info["confidence"]
                ))
        
        return self._generate_report(techniques)
    
    def _analyze_imports(self, pe: 'pefile.PE') -> List[DetectedTechnique]:
        """Analyze PE imports for anti-analysis APIs."""
        techniques = []
        
        if not hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            return techniques
        
        for entry in pe.DIRECTORY_ENTRY_IMPORT:
            dll_name = entry.dll.decode('utf-8', errors='ignore').lower()
            
            for imp in entry.imports:
                if not imp.name:
                    continue
                
                func_name = imp.name.decode('utf-8', errors='ignore')
                
                # Check anti-debug APIs
                if func_name in ANTI_DEBUG_APIS:
                    info = ANTI_DEBUG_APIS[func_name]
                    techniques.append(DetectedTechnique(
                        name=func_name,
                        category=TechniqueCategory.ANTI_DEBUG,
                        mitre=MITRETechnique.T1622,
                        description=info["description"],
                        location=f"import from {dll_name}",
                        confidence=info["confidence"],
                        bypass_hint=info.get("bypass", ""),
                        details={"dll": dll_name, "hint": imp.hint if imp.hint else 0}
                    ))
                
                # Check anti-VM APIs
                if func_name in ANTI_VM_APIS:
                    info = ANTI_VM_APIS[func_name]
                    techniques.append(DetectedTechnique(
                        name=func_name,
                        category=TechniqueCategory.ANTI_VM,
                        mitre=MITRETechnique.T1497_001,
                        description=info["description"],
                        location=f"import from {dll_name}",
                        confidence=info["confidence"],
                        details={"dll": dll_name}
                    ))
        
        return techniques
    
    def _analyze_strings(self, pe: 'pefile.PE') -> List[DetectedTechnique]:
        """Analyze PE strings for anti-analysis patterns."""
        techniques = []
        
        # Extract strings from all sections
        for section in pe.sections:
            try:
                data = section.get_data()
                strings = self._extract_strings(data)
                
                section_name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
                
                for s in strings:
                    techniques.extend(self._check_string_patterns(s, f"section {section_name}"))
                    
            except Exception as e:
                logger.debug(f"String extraction error: {e}")
        
        return techniques
    
    def _check_string_patterns(self, s: str, location: str) -> List[DetectedTechnique]:
        """Check a string against known patterns."""
        techniques = []
        
        # Anti-debug patterns
        for pattern, confidence, desc in ANTI_DEBUG_STRINGS:
            if re.search(pattern, s, re.IGNORECASE):
                techniques.append(DetectedTechnique(
                    name=pattern,
                    category=TechniqueCategory.ANTI_DEBUG,
                    mitre=MITRETechnique.T1622,
                    description=desc,
                    location=location,
                    confidence=confidence,
                    details={"matched_string": s[:100]}
                ))
        
        # Anti-VM patterns
        for pattern, confidence, desc in ANTI_VM_STRINGS:
            if re.search(pattern, s, re.IGNORECASE):
                techniques.append(DetectedTechnique(
                    name=pattern,
                    category=TechniqueCategory.ANTI_VM,
                    mitre=MITRETechnique.T1497_001,
                    description=desc,
                    location=location,
                    confidence=confidence,
                    details={"matched_string": s[:100]}
                ))
        
        # Anti-sandbox patterns
        for pattern, confidence, desc in ANTI_SANDBOX_STRINGS:
            if re.search(pattern, s, re.IGNORECASE):
                techniques.append(DetectedTechnique(
                    name=pattern,
                    category=TechniqueCategory.ANTI_SANDBOX,
                    mitre=MITRETechnique.T1497_001,
                    description=desc,
                    location=location,
                    confidence=confidence,
                    details={"matched_string": s[:100]}
                ))
        
        # Custom patterns
        for pattern, confidence, desc in self._custom_patterns:
            if re.search(pattern, s, re.IGNORECASE):
                techniques.append(DetectedTechnique(
                    name=pattern,
                    category=TechniqueCategory.ENVIRONMENT,
                    mitre=None,
                    description=desc,
                    location=location,
                    confidence=confidence,
                    details={"matched_string": s[:100]}
                ))
        
        return techniques
    
    def _extract_strings(self, data: bytes, min_length: int = 4) -> List[str]:
        """Extract ASCII and Unicode strings from data."""
        strings = []
        
        # ASCII strings
        ascii_pattern = rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}'
        for match in re.finditer(ascii_pattern, data):
            try:
                strings.append(match.group().decode('ascii'))
            except:
                pass
        
        # Unicode strings (UTF-16LE)
        i = 0
        while i < len(data) - 1:
            if data[i+1] == 0 and 32 <= data[i] < 127:
                chars = []
                start = i
                while i < len(data) - 1 and data[i+1] == 0 and 32 <= data[i] < 127:
                    chars.append(chr(data[i]))
                    i += 2
                if len(chars) >= min_length:
                    strings.append(''.join(chars))
            else:
                i += 1
        
        return strings
    
    def _generate_report(self, techniques: List[DetectedTechnique]) -> AntiAnalysisReport:
        """Generate the final analysis report."""
        # Deduplicate techniques
        seen = set()
        unique_techniques = []
        for t in techniques:
            key = (t.name, t.category)
            if key not in seen:
                seen.add(key)
                unique_techniques.append(t)
        
        # Calculate risk score
        risk_score = self._calculate_risk_score(unique_techniques)
        
        # Get MITRE techniques
        mitre_set = set()
        for t in unique_techniques:
            if t.mitre:
                mitre_set.add(t.mitre.value)
        
        # Generate summary
        summary = self._generate_summary(unique_techniques, risk_score)
        
        # Generate recommendations
        recommendations = self._generate_recommendations(unique_techniques)
        
        return AntiAnalysisReport(
            techniques=unique_techniques,
            risk_score=risk_score,
            summary=summary,
            recommendations=recommendations,
            mitre_techniques=sorted(list(mitre_set))
        )
    
    def _calculate_risk_score(self, techniques: List[DetectedTechnique]) -> float:
        """Calculate overall risk score (0-100)."""
        if not techniques:
            return 0.0
        
        # Weight by category
        category_weights = {
            TechniqueCategory.ANTI_DEBUG: 1.5,
            TechniqueCategory.ANTI_VM: 1.2,
            TechniqueCategory.ANTI_SANDBOX: 1.3,
            TechniqueCategory.ANTI_DISASM: 1.1,
            TechniqueCategory.TIMING: 0.8,
            TechniqueCategory.ENVIRONMENT: 0.7,
        }
        
        total_score = 0.0
        for t in techniques:
            weight = category_weights.get(t.category, 1.0)
            total_score += t.confidence * weight * 10
        
        # Cap at 100
        return min(100.0, total_score)
    
    def _generate_summary(self, techniques: List[DetectedTechnique], 
                         risk_score: float) -> str:
        """Generate human-readable summary."""
        if not techniques:
            return "No anti-analysis techniques detected."
        
        categories = {}
        for t in techniques:
            cat = t.category.value
            categories[cat] = categories.get(cat, 0) + 1
        
        parts = [f"Detected {len(techniques)} anti-analysis technique(s)"]
        for cat, count in sorted(categories.items(), key=lambda x: -x[1]):
            parts.append(f"- {cat}: {count}")
        
        if risk_score >= 70:
            parts.append("\n⚠️ HIGH RISK: Strong evidence of anti-analysis mechanisms")
        elif risk_score >= 40:
            parts.append("\n⚡ MEDIUM RISK: Some anti-analysis indicators found")
        else:
            parts.append("\n✓ LOW RISK: Few indicators, may be false positives")
        
        return '\n'.join(parts)
    
    def _generate_recommendations(self, techniques: List[DetectedTechnique]) -> List[str]:
        """Generate analysis recommendations."""
        recommendations = []
        
        has_anti_debug = any(t.category == TechniqueCategory.ANTI_DEBUG for t in techniques)
        has_anti_vm = any(t.category == TechniqueCategory.ANTI_VM for t in techniques)
        has_timing = any(t.category == TechniqueCategory.TIMING for t in techniques)
        
        if has_anti_debug:
            recommendations.append("Use anti-anti-debug plugins (ScyllaHide, TitanHide)")
            recommendations.append("Patch PEB.BeingDebugged and NtGlobalFlag")
            recommendations.append("Consider using a kernel debugger")
        
        if has_anti_vm:
            recommendations.append("Use physical machine for analysis if possible")
            recommendations.append("Configure VM to hide virtualization artifacts")
            recommendations.append("Remove VM tools before analysis")
        
        if has_timing:
            recommendations.append("Hook timing APIs to return consistent values")
            recommendations.append("Use instruction tracing instead of breakpoints")
        
        if not recommendations:
            recommendations.append("Standard analysis approach should work")
        
        return recommendations


def quick_check(file_path: str) -> Tuple[bool, List[str]]:
    """
    Quick check for anti-analysis indicators.
    
    Returns:
        Tuple of (has_anti_analysis, list of indicators)
    """
    detector = AntiAnalysisDetector()
    report = detector.analyze(file_path)
    
    indicators = [t.name for t in report.techniques if t.confidence >= 0.6]
    return len(indicators) > 0, indicators


