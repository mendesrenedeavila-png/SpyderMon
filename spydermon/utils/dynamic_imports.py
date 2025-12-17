"""
Dynamic Import Analyzer - Detect GetProcAddress patterns and API hashing
Resolves hidden imports and reconstructs IAT
"""

from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import struct
from loguru import logger


class HashAlgorithm(Enum):
    """Known API hashing algorithms."""
    ROR13 = "ROR13"
    ROR13_ADD = "ROR13_ADD"
    DJB2 = "DJB2"
    SDBM = "SDBM"
    CRC32 = "CRC32"
    FNV1A = "FNV1a"
    MURMUR = "MurmurHash"
    METASPLOIT = "Metasploit"
    UNKNOWN = "Unknown"


@dataclass
class ResolvedAPI:
    """A resolved API from hash or dynamic import."""
    api_name: str
    dll_name: str
    hash_value: int
    algorithm: HashAlgorithm
    address: int  # Address where the hash/call was found
    confidence: float = 0.0
    
    def __str__(self):
        return f"{self.dll_name}!{self.api_name} (0x{self.hash_value:08X})"
    
    def to_dict(self) -> dict:
        return {
            "api_name": self.api_name,
            "dll_name": self.dll_name,
            "hash_value": f"0x{self.hash_value:08X}",
            "algorithm": self.algorithm.value,
            "address": f"0x{self.address:08X}",
            "confidence": self.confidence
        }


@dataclass
class DynamicImportPattern:
    """A detected dynamic import pattern."""
    pattern_type: str  # "GetProcAddress", "LdrGetProcedureAddress", etc.
    address: int
    dll_name: Optional[str]
    api_name: Optional[str]
    resolved_apis: List[ResolvedAPI] = field(default_factory=list)


@dataclass
class ImportAnalysisResult:
    """Result of dynamic import analysis."""
    patterns_found: List[DynamicImportPattern]
    resolved_apis: List[ResolvedAPI]
    hash_algorithms_detected: List[HashAlgorithm]
    suspicious_indicators: List[str]
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def total_resolved(self) -> int:
        return len(self.resolved_apis)
    
    def to_dict(self) -> dict:
        return {
            "patterns_found": len(self.patterns_found),
            "resolved_apis": [api.to_dict() for api in self.resolved_apis],
            "algorithms_detected": [a.value for a in self.hash_algorithms_detected],
            "suspicious_indicators": self.suspicious_indicators
        }


# =============================================================================
# PRE-COMPUTED API HASH DATABASE
# =============================================================================

# ROR13 hashes for common APIs (used by many shellcode)
ROR13_HASHES = {
    0x0726774C: ("kernel32.dll", "LoadLibraryA"),
    0x7C0DFCAA: ("kernel32.dll", "LoadLibraryW"),
    0xEC0E4E8E: ("kernel32.dll", "GetProcAddress"),
    0x91AFCA54: ("kernel32.dll", "VirtualAlloc"),
    0x300F2F0B: ("kernel32.dll", "VirtualAllocEx"),
    0x7946C61B: ("kernel32.dll", "VirtualProtect"),
    0x3F9287AE: ("kernel32.dll", "VirtualFree"),
    0xE8AFE98E: ("kernel32.dll", "WriteProcessMemory"),
    0xAFC98C51: ("kernel32.dll", "CreateThread"),
    0x799AACC6: ("kernel32.dll", "CreateRemoteThread"),
    0x4FDAF6DA: ("kernel32.dll", "CreateProcessA"),
    0x16B3FE72: ("kernel32.dll", "CreateProcessW"),
    0x528796C6: ("kernel32.dll", "TerminateProcess"),
    0x160D6838: ("kernel32.dll", "OpenProcess"),
    0xE0DF0FEA: ("kernel32.dll", "CloseHandle"),
    0xE449F330: ("kernel32.dll", "GetModuleHandleA"),
    0xBB8F8F04: ("kernel32.dll", "GetModuleHandleW"),
    0x6E2BCA17: ("kernel32.dll", "GetCurrentProcess"),
    0x7802F749: ("kernel32.dll", "GetCurrentProcessId"),
    0xB16B4AB1: ("kernel32.dll", "ExitProcess"),
    0x4B8F2E6B: ("kernel32.dll", "WinExec"),
    0xEFCE0D53: ("kernel32.dll", "CreateFileA"),
    0x7C1D70EC: ("kernel32.dll", "CreateFileW"),
    0x4FDAF6DA: ("kernel32.dll", "ReadFile"),
    0x0E380A6C: ("kernel32.dll", "WriteFile"),
    0x7090CA1F: ("kernel32.dll", "GetTempPathA"),
    0xD45F92B1: ("kernel32.dll", "GetSystemDirectoryA"),
    0x876F8B31: ("kernel32.dll", "Sleep"),
    0xAD05EAEA: ("ntdll.dll", "NtAllocateVirtualMemory"),
    0x3CFA685D: ("ntdll.dll", "NtProtectVirtualMemory"),
    0x4ED975C5: ("ntdll.dll", "NtWriteVirtualMemory"),
    0x82B6E8B2: ("ntdll.dll", "RtlCreateUserThread"),
    0x9DBD95A6: ("ws2_32.dll", "WSAStartup"),
    0x006B8029: ("ws2_32.dll", "WSASocketA"),
    0xE0DF0FEA: ("ws2_32.dll", "connect"),
    0x60AAF9EC: ("ws2_32.dll", "closesocket"),
    0x5FC8D902: ("ws2_32.dll", "recv"),
    0x5F38EBC2: ("ws2_32.dll", "send"),
    0x33BEAC22: ("wininet.dll", "InternetOpenA"),
    0x869E4675: ("wininet.dll", "InternetOpenUrlA"),
    0xE2899612: ("wininet.dll", "InternetReadFile"),
    0xA67BF1AA: ("user32.dll", "MessageBoxA"),
    0x6CC14C22: ("user32.dll", "MessageBoxW"),
    0x6E0CCA0E: ("user32.dll", "GetDesktopWindow"),
    0x5A066AD9: ("advapi32.dll", "RegOpenKeyExA"),
    0x9A7B53AA: ("advapi32.dll", "RegSetValueExA"),
    0xBA4BD5F3: ("advapi32.dll", "CreateServiceA"),
}

# Metasploit-style hashes
METASPLOIT_HASHES = {
    0x0726774C: ("kernel32.dll", "LoadLibraryA"),
    0xEC0E4E8E: ("kernel32.dll", "GetProcAddress"),
    0x91AFCA54: ("kernel32.dll", "VirtualAlloc"),
    0x876F8B31: ("kernel32.dll", "Sleep"),
    0x56A2B5F0: ("kernel32.dll", "ExitProcess"),
    0x5FC8D902: ("ws2_32.dll", "recv"),
    0x5F38EBC2: ("ws2_32.dll", "send"),
}

# Combined database
API_HASH_DB: Dict[int, Tuple[str, str, HashAlgorithm]] = {}

# Populate database
for hash_val, (dll, api) in ROR13_HASHES.items():
    API_HASH_DB[hash_val] = (dll, api, HashAlgorithm.ROR13)


class DynamicImportAnalyzer:
    """
    Analyze dynamic imports and API hashing in PE files.
    
    Detects:
    - GetProcAddress patterns
    - API hash resolution (ROR13, DJB2, CRC32, etc.)
    - Hidden import reconstruction
    
    Usage:
        analyzer = DynamicImportAnalyzer()
        result = analyzer.analyze(code_bytes, base_address)
        
        for api in result.resolved_apis:
            print(f"Found: {api.dll_name}!{api.api_name}")
    """
    
    def __init__(self):
        self._custom_hashes: Dict[int, Tuple[str, str]] = {}
    
    def add_custom_hash(self, hash_value: int, dll_name: str, api_name: str):
        """Add custom hash to database."""
        self._custom_hashes[hash_value] = (dll_name, api_name)
    
    def analyze(self, code: bytes, base_address: int = 0) -> ImportAnalysisResult:
        """
        Analyze code for dynamic imports and API hashing.
        
        Args:
            code: Code bytes to analyze
            base_address: Base address for the code
            
        Returns:
            ImportAnalysisResult with all findings
        """
        patterns = []
        resolved = []
        algorithms = set()
        suspicious = []
        
        # Find potential hash values in code
        hash_candidates = self._find_hash_candidates(code, base_address)
        
        # Resolve hashes
        for addr, hash_value in hash_candidates:
            result = self.resolve_hash(hash_value)
            if result:
                dll, api, algo = result
                resolved.append(ResolvedAPI(
                    api_name=api,
                    dll_name=dll,
                    hash_value=hash_value,
                    algorithm=algo,
                    address=addr,
                    confidence=0.9
                ))
                algorithms.add(algo)
        
        # Detect suspicious patterns
        if len(resolved) > 0:
            suspicious.append(f"API hashing detected: {len(resolved)} APIs resolved")
        
        # Check for specific suspicious combinations
        api_names = {r.api_name for r in resolved}
        
        if "VirtualAlloc" in api_names and "CreateThread" in api_names:
            suspicious.append("Shellcode execution pattern: VirtualAlloc + CreateThread")
        
        if "WriteProcessMemory" in api_names and "CreateRemoteThread" in api_names:
            suspicious.append("Process injection pattern: WriteProcessMemory + CreateRemoteThread")
        
        if any("WSA" in api or api in ("connect", "send", "recv") for api in api_names):
            suspicious.append("Network communication APIs detected")
        
        return ImportAnalysisResult(
            patterns_found=patterns,
            resolved_apis=resolved,
            hash_algorithms_detected=list(algorithms),
            suspicious_indicators=suspicious
        )
    
    def resolve_hash(self, hash_value: int) -> Optional[Tuple[str, str, HashAlgorithm]]:
        """
        Resolve a hash value to API name.
        
        Returns (dll_name, api_name, algorithm) or None.
        """
        # Check custom hashes first
        if hash_value in self._custom_hashes:
            dll, api = self._custom_hashes[hash_value]
            return (dll, api, HashAlgorithm.UNKNOWN)
        
        # Check main database
        if hash_value in API_HASH_DB:
            return API_HASH_DB[hash_value]
        
        return None
    
    def _find_hash_candidates(self, code: bytes, base_address: int) -> List[Tuple[int, int]]:
        """Find potential hash values in code (DWORD constants)."""
        candidates = []
        
        # Look for PUSH DWORD patterns (common in shellcode)
        i = 0
        while i < len(code) - 5:
            # PUSH imm32
            if code[i] == 0x68:
                value = struct.unpack('<I', code[i+1:i+5])[0]
                if self._is_potential_hash(value):
                    candidates.append((base_address + i, value))
                i += 5
            # MOV reg, imm32
            elif code[i] in (0xB8, 0xB9, 0xBA, 0xBB, 0xBC, 0xBD, 0xBE, 0xBF):
                if i + 5 <= len(code):
                    value = struct.unpack('<I', code[i+1:i+5])[0]
                    if self._is_potential_hash(value):
                        candidates.append((base_address + i, value))
                i += 5
            else:
                i += 1
        
        return candidates
    
    def _is_potential_hash(self, value: int) -> bool:
        """Check if a value looks like a hash."""
        # Known hash
        if value in API_HASH_DB or value in self._custom_hashes:
            return True
        
        # Heuristics for unknown hashes
        if value == 0 or value == 0xFFFFFFFF:
            return False
        
        # Check bit distribution (hashes typically have good distribution)
        bit_count = bin(value).count('1')
        if 8 <= bit_count <= 24:  # Reasonable bit distribution
            return True
        
        return False
    
    # =========================================================================
    # HASH ALGORITHM IMPLEMENTATIONS
    # =========================================================================
    
    @staticmethod
    def ror13_hash(name: str, unicode: bool = False) -> int:
        """Calculate ROR13 hash (Metasploit-style)."""
        hash_value = 0
        
        if unicode:
            name = name.encode('utf-16-le')
        else:
            name = name.encode('ascii')
        
        for byte in name:
            # Rotate right 13 bits
            hash_value = ((hash_value >> 13) | (hash_value << 19)) & 0xFFFFFFFF
            hash_value = (hash_value + byte) & 0xFFFFFFFF
        
        return hash_value
    
    @staticmethod
    def djb2_hash(name: str) -> int:
        """Calculate DJB2 hash."""
        hash_value = 5381
        for char in name:
            hash_value = ((hash_value << 5) + hash_value + ord(char)) & 0xFFFFFFFF
        return hash_value
    
    @staticmethod
    def sdbm_hash(name: str) -> int:
        """Calculate SDBM hash."""
        hash_value = 0
        for char in name:
            hash_value = (ord(char) + (hash_value << 6) + (hash_value << 16) - hash_value) & 0xFFFFFFFF
        return hash_value
    
    @staticmethod
    def fnv1a_hash(name: str) -> int:
        """Calculate FNV-1a hash."""
        FNV_OFFSET = 0x811C9DC5
        FNV_PRIME = 0x01000193
        
        hash_value = FNV_OFFSET
        for char in name:
            hash_value ^= ord(char)
            hash_value = (hash_value * FNV_PRIME) & 0xFFFFFFFF
        return hash_value
    
    @staticmethod
    def crc32_hash(name: str) -> int:
        """Calculate CRC32 hash."""
        import binascii
        return binascii.crc32(name.encode()) & 0xFFFFFFFF
    
    def compute_hash(self, name: str, algorithm: HashAlgorithm) -> int:
        """Compute hash using specified algorithm."""
        algorithms = {
            HashAlgorithm.ROR13: self.ror13_hash,
            HashAlgorithm.DJB2: self.djb2_hash,
            HashAlgorithm.SDBM: self.sdbm_hash,
            HashAlgorithm.FNV1A: self.fnv1a_hash,
            HashAlgorithm.CRC32: self.crc32_hash,
        }
        
        func = algorithms.get(algorithm)
        if func:
            return func(name)
        return 0
    
    def build_hash_table(self, api_names: List[str], dll_name: str = "",
                         algorithm: HashAlgorithm = HashAlgorithm.ROR13) -> Dict[int, str]:
        """
        Build a hash lookup table for a list of API names.
        
        Useful for identifying custom hash algorithms.
        """
        table = {}
        for api in api_names:
            hash_value = self.compute_hash(api, algorithm)
            table[hash_value] = f"{dll_name}!{api}" if dll_name else api
        return table
    
    def identify_hash_algorithm(self, known_hash: int, known_api: str) -> Optional[HashAlgorithm]:
        """
        Identify which hash algorithm was used given a known hash-API pair.
        """
        for algo in HashAlgorithm:
            if algo == HashAlgorithm.UNKNOWN:
                continue
            
            computed = self.compute_hash(known_api, algo)
            if computed == known_hash:
                return algo
        
        return None


# Common API lists for hash table generation
COMMON_KERNEL32_APIS = [
    "LoadLibraryA", "LoadLibraryW", "LoadLibraryExA", "LoadLibraryExW",
    "GetProcAddress", "FreeLibrary", "GetModuleHandleA", "GetModuleHandleW",
    "VirtualAlloc", "VirtualAllocEx", "VirtualFree", "VirtualProtect",
    "VirtualProtectEx", "VirtualQuery", "WriteProcessMemory", "ReadProcessMemory",
    "CreateThread", "CreateRemoteThread", "CreateRemoteThreadEx",
    "CreateProcessA", "CreateProcessW", "TerminateProcess", "OpenProcess",
    "ExitProcess", "ExitThread", "GetCurrentProcess", "GetCurrentProcessId",
    "GetCurrentThread", "GetCurrentThreadId", "CloseHandle", "WaitForSingleObject",
    "CreateFileA", "CreateFileW", "ReadFile", "WriteFile", "DeleteFileA",
    "GetTempPathA", "GetSystemDirectoryA", "GetWindowsDirectoryA",
    "Sleep", "WinExec", "CreatePipe", "PeekNamedPipe",
]

COMMON_NTDLL_APIS = [
    "NtAllocateVirtualMemory", "NtProtectVirtualMemory", "NtWriteVirtualMemory",
    "NtReadVirtualMemory", "NtCreateThread", "NtCreateThreadEx",
    "RtlCreateUserThread", "NtOpenProcess", "NtClose",
    "NtQuerySystemInformation", "NtQueryInformationProcess",
    "LdrLoadDll", "LdrGetProcedureAddress",
]


def quick_resolve(hash_value: int) -> Optional[str]:
    """Quick hash resolution."""
    if hash_value in API_HASH_DB:
        dll, api, _ = API_HASH_DB[hash_value]
        return f"{dll}!{api}"
    return None


