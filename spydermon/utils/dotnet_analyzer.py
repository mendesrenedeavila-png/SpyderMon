"""
.NET Assembly Analyzer - Analyze .NET executables without external tools
Parse metadata, types, and suspicious patterns in .NET assemblies
"""

import struct
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass


@dataclass
class DotNetMetadata:
    """Metadata extracted from .NET assembly."""
    runtime_version: str = ""
    target_framework: str = ""
    entry_point: str = ""
    module_name: str = ""
    types: List[str] = None
    methods: List[str] = None
    strings: List[str] = None
    references: List[str] = None
    resources: List[str] = None
    is_obfuscated: bool = False
    obfuscation_hints: List[str] = None
    
    def __post_init__(self):
        self.types = self.types or []
        self.methods = self.methods or []
        self.strings = self.strings or []
        self.references = self.references or []
        self.resources = self.resources or []
        self.obfuscation_hints = self.obfuscation_hints or []


class DotNetAnalyzer:
    """
    Analyze .NET assemblies without external dependencies.
    
    Extracts:
    - Runtime version and framework
    - Types, methods, and strings
    - Assembly references
    - Obfuscation detection
    
    Note: Full decompilation requires ILSpy/dnSpy.
    This provides metadata and pattern analysis.
    """
    
    # CLI header signature
    CLI_HEADER_SIGNATURE = b'\x48\x00\x00\x00'  # Size
    
    # Known obfuscators
    OBFUSCATORS = {
        "ConfuserEx": [b"ConfuserEx", b"Confuser.Core"],
        "Dotfuscator": [b"DotfuscatorAttribute", b"Dotfuscator"],
        "SmartAssembly": [b"SmartAssembly", b"{SmartAssembly}"],
        ".NET Reactor": [b".NET Reactor", b"ReactorHelper"],
        "Eazfuscator": [b"Eazfuscator", b"EazObfuscator"],
        "Babel": [b"Babel.Obfuscator", b"BabelAttribute"],
        "Crypto Obfuscator": [b"CryptoObfuscator", b"coVM"],
        "Agile.NET": [b"Agile.NET", b"CliSecure"]
    }
    
    # Suspicious .NET APIs
    SUSPICIOUS_APIS = [
        "System.Reflection.Assembly.Load",
        "System.Reflection.Emit",
        "System.Runtime.InteropServices.DllImport",
        "System.Runtime.InteropServices.Marshal",
        "System.Runtime.CompilerServices.RuntimeHelpers",
        "Process.Start",
        "WebClient.DownloadString",
        "WebClient.DownloadFile",
        "HttpClient",
        "Socket",
        "CryptoStream",
        "FromBase64String",
        "Encoding.UTF8.GetString",
        "Assembly.Load",
        "MethodInfo.Invoke",
        "CreateObject"
    ]
    
    def __init__(self):
        pass
    
    def analyze(self, file_path: str) -> Optional[DotNetMetadata]:
        """
        Analyze .NET assembly.
        
        Args:
            file_path: Path to .NET executable
        
        Returns:
            DotNetMetadata or None if not .NET
        """
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Check if it's a PE
            if not data.startswith(b'MZ'):
                return None
            
            # Check for .NET signature
            if not self._is_dotnet(data):
                return None
            
            metadata = DotNetMetadata()
            
            # Extract runtime version
            metadata.runtime_version = self._get_runtime_version(data)
            
            # Extract strings
            metadata.strings = self._extract_dotnet_strings(data)
            
            # Extract references
            metadata.references = self._extract_references(data)
            
            # Detect obfuscation
            obf_result = self._detect_obfuscation(data)
            metadata.is_obfuscated = obf_result[0]
            metadata.obfuscation_hints = obf_result[1]
            
            # Extract type names (from metadata strings)
            metadata.types = self._extract_type_patterns(metadata.strings)
            
            # Check for suspicious APIs
            metadata.methods = self._find_suspicious_apis(metadata.strings)
            
            return metadata
            
        except Exception:
            return None
    
    def _is_dotnet(self, data: bytes) -> bool:
        """Check if PE is a .NET assembly."""
        # Look for .NET CLI header pointer in PE optional header
        # Also check for common .NET strings
        dotnet_markers = [
            b'_CorExeMain',
            b'_CorDllMain',
            b'mscoree.dll',
            b'.NET Framework',
            b'System.Runtime',
            b'mscorlib'
        ]
        
        return any(marker in data for marker in dotnet_markers)
    
    def _get_runtime_version(self, data: bytes) -> str:
        """Extract .NET runtime version."""
        # Look for version string patterns
        import re
        
        # Pattern for runtime version
        patterns = [
            rb'v\d+\.\d+\.\d+',
            rb'\.NET Framework \d+\.\d+',
            rb'\.NET \d+\.\d+'
        ]
        
        for pattern in patterns:
            match = re.search(pattern, data)
            if match:
                return match.group(0).decode('utf-8', errors='ignore')
        
        return "Unknown"
    
    def _extract_dotnet_strings(self, data: bytes) -> List[str]:
        """Extract strings from .NET assembly."""
        strings = []
        
        # Extract ASCII strings
        import re
        ascii_pattern = rb'[\x20-\x7e]{4,100}'
        for match in re.finditer(ascii_pattern, data):
            s = match.group(0).decode('ascii', errors='ignore')
            if self._is_interesting_string(s):
                strings.append(s)
        
        # Extract Unicode strings
        unicode_pattern = rb'(?:[\x20-\x7e]\x00){4,50}'
        for match in re.finditer(unicode_pattern, data):
            try:
                s = match.group(0).decode('utf-16-le', errors='ignore')
                if self._is_interesting_string(s):
                    strings.append(s)
            except:
                pass
        
        return list(set(strings))[:500]  # Limit
    
    def _is_interesting_string(self, s: str) -> bool:
        """Check if string is interesting."""
        # Filter out garbage
        if len(s) < 4:
            return False
        if s.count('\\x') > 2:
            return False
        
        # Interesting patterns
        interesting = [
            'http', 'https', 'ftp',
            'System.', 'Microsoft.', 
            '.dll', '.exe',
            'Get', 'Set', 'Load', 'Create',
            'Password', 'Credential', 'Key',
            'Encrypt', 'Decrypt', 'Base64',
            'Process', 'Thread', 'Memory',
            'Registry', 'File', 'Network'
        ]
        
        return any(pattern.lower() in s.lower() for pattern in interesting)
    
    def _extract_references(self, data: bytes) -> List[str]:
        """Extract assembly references."""
        refs = []
        
        # Common .NET assemblies
        assemblies = [
            'mscorlib', 'System', 'System.Core', 'System.Data',
            'System.Drawing', 'System.Windows.Forms', 'System.Net',
            'System.Security', 'System.Xml', 'System.IO',
            'System.Reflection', 'System.Runtime', 'System.Threading',
            'Microsoft.VisualBasic', 'Microsoft.CSharp',
            'WindowsBase', 'PresentationCore', 'PresentationFramework'
        ]
        
        for asm in assemblies:
            if asm.encode() in data:
                refs.append(asm)
        
        return refs
    
    def _detect_obfuscation(self, data: bytes) -> Tuple[bool, List[str]]:
        """Detect obfuscation in assembly."""
        hints = []
        
        for obfuscator, signatures in self.OBFUSCATORS.items():
            for sig in signatures:
                if sig in data:
                    hints.append(obfuscator)
                    break
        
        # Additional obfuscation indicators
        # Check for high entropy strings (base64-like)
        import re
        b64_pattern = rb'[A-Za-z0-9+/]{50,}={0,2}'
        b64_count = len(re.findall(b64_pattern, data))
        if b64_count > 10:
            hints.append("Possible Base64 encoded data")
        
        # Check for unusual characters in strings (Unicode obfuscation)
        unicode_obf = rb'[\u0400-\u04FF]'  # Cyrillic
        if re.search(unicode_obf, data):
            hints.append("Unicode character mixing")
        
        return len(hints) > 0, hints
    
    def _extract_type_patterns(self, strings: List[str]) -> List[str]:
        """Extract type-like patterns from strings."""
        types = []
        
        for s in strings:
            # Pattern: Namespace.ClassName
            if '.' in s and s[0].isupper():
                parts = s.split('.')
                if all(p[0].isupper() if p else False for p in parts[:2] if p):
                    types.append(s)
        
        return types[:100]
    
    def _find_suspicious_apis(self, strings: List[str]) -> List[str]:
        """Find suspicious API usage."""
        found = []
        
        for s in strings:
            for api in self.SUSPICIOUS_APIS:
                if api.lower() in s.lower():
                    found.append(api)
        
        return list(set(found))
    
    def get_risk_indicators(self, metadata: DotNetMetadata) -> List[Dict]:
        """Get risk indicators from analysis."""
        indicators = []
        
        if metadata.is_obfuscated:
            indicators.append({
                "type": "obfuscation",
                "severity": "high",
                "details": metadata.obfuscation_hints
            })
        
        suspicious_methods = [m for m in metadata.methods if m in self.SUSPICIOUS_APIS]
        if suspicious_methods:
            indicators.append({
                "type": "suspicious_apis",
                "severity": "medium",
                "details": suspicious_methods
            })
        
        # Check for download/execute pattern
        download_exec = any('download' in m.lower() for m in metadata.methods) and \
                        any('load' in m.lower() or 'invoke' in m.lower() for m in metadata.methods)
        if download_exec:
            indicators.append({
                "type": "download_execute",
                "severity": "critical",
                "details": ["Download and execute pattern detected"]
            })
        
        return indicators


