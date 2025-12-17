"""
Function Identifier - Recognize library functions using signatures
Similar to IDA's FLIRT (Fast Library Identification and Recognition Technology)
"""

from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
import hashlib
import json
from loguru import logger

try:
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


@dataclass
class FunctionSignature:
    """A function signature for matching."""
    name: str
    library: str
    pattern: bytes  # First N bytes of function
    mask: bytes     # Mask for wildcard bytes (0xFF = match, 0x00 = wildcard)
    size_hint: int = 0
    crc16: int = 0  # CRC of remaining bytes
    tail_bytes: bytes = b""
    
    def matches(self, data: bytes) -> bool:
        """Check if data matches this signature."""
        if len(data) < len(self.pattern):
            return False
        
        for i, (p, m) in enumerate(zip(self.pattern, self.mask)):
            if m == 0xFF and data[i] != p:
                return False
        
        return True
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "library": self.library,
            "pattern": self.pattern.hex(),
            "size_hint": self.size_hint
        }


@dataclass
class IdentifiedFunction:
    """A function identified by signature matching."""
    address: int
    name: str
    library: str
    confidence: float
    signature: Optional[FunctionSignature] = None
    size: int = 0
    
    def __str__(self):
        return f"0x{self.address:08X}: {self.library}!{self.name} ({self.confidence:.0%})"
    
    def to_dict(self) -> dict:
        return {
            "address": f"0x{self.address:08X}",
            "name": self.name,
            "library": self.library,
            "confidence": self.confidence,
            "size": self.size
        }


@dataclass
class IdentificationResult:
    """Result of function identification."""
    identified: List[IdentifiedFunction]
    unidentified_count: int
    libraries_detected: Set[str]
    total_functions: int
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def identification_rate(self) -> float:
        if self.total_functions == 0:
            return 0.0
        return len(self.identified) / self.total_functions
    
    def to_dict(self) -> dict:
        return {
            "identified_count": len(self.identified),
            "unidentified_count": self.unidentified_count,
            "identification_rate": f"{self.identification_rate:.1%}",
            "libraries": list(self.libraries_detected),
            "functions": [f.to_dict() for f in self.identified[:100]]
        }


# =============================================================================
# BUILT-IN SIGNATURE DATABASE
# =============================================================================

# Common CRT function patterns (x86)
CRT_SIGNATURES_X86 = [
    FunctionSignature(
        name="memcpy", library="msvcrt",
        pattern=bytes([0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x57, 0x56, 0x8B]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="memset", library="msvcrt",
        pattern=bytes([0x8B, 0xFF, 0x55, 0x8B, 0xEC, 0x57, 0x8B, 0x7D]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="strlen", library="msvcrt",
        pattern=bytes([0x8B, 0x54, 0x24, 0x04, 0x33, 0xC0]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="strcmp", library="msvcrt",
        pattern=bytes([0x8B, 0x4C, 0x24, 0x04, 0x8B, 0x54, 0x24, 0x08]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="strcpy", library="msvcrt",
        pattern=bytes([0x8B, 0xC1, 0x8A, 0x10, 0x40, 0x84, 0xD2]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="_alloca_probe", library="msvcrt",
        pattern=bytes([0x51, 0x3D, 0x00, 0x10, 0x00, 0x00]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="__security_cookie", library="msvcrt",
        pattern=bytes([0x33, 0xC5, 0x89, 0x45, 0xFC]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
]

# Common CRT function patterns (x64)
CRT_SIGNATURES_X64 = [
    FunctionSignature(
        name="memcpy", library="msvcrt",
        pattern=bytes([0x48, 0x8B, 0xC4, 0x48, 0x89, 0x58, 0x08]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="memset", library="msvcrt",
        pattern=bytes([0x48, 0x8B, 0xC4, 0x4C, 0x89, 0x40]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="strlen", library="msvcrt",
        pattern=bytes([0x48, 0x8B, 0xC1, 0x48, 0xF7, 0xD0]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
]

# Common crypto function patterns
CRYPTO_SIGNATURES = [
    FunctionSignature(
        name="MD5_Init", library="crypto",
        pattern=bytes([0xC7, 0x01, 0x01, 0x23, 0x45, 0x67]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="SHA1_Init", library="crypto",
        pattern=bytes([0xC7, 0x01, 0x01, 0x23, 0x45, 0x67, 0xC7, 0x41]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="RC4_set_key", library="crypto",
        pattern=bytes([0x33, 0xC0, 0x89, 0x04, 0x81, 0x40, 0x3D, 0x00, 0x01]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="AES_encrypt", library="crypto",
        pattern=bytes([0x8B, 0x44, 0x24, 0x04, 0x8B, 0x4C, 0x24, 0x08, 0x53]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
]

# Compression library signatures
COMPRESSION_SIGNATURES = [
    FunctionSignature(
        name="deflate", library="zlib",
        pattern=bytes([0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x3C]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="inflate", library="zlib",
        pattern=bytes([0x55, 0x8B, 0xEC, 0x83, 0xEC, 0x44]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
    FunctionSignature(
        name="LZ4_compress", library="lz4",
        pattern=bytes([0x55, 0x8B, 0xEC, 0x8B, 0x45, 0x08]),
        mask=bytes([0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF])
    ),
]


class FunctionIdentifier:
    """
    Identify library functions using pattern matching.
    
    Features:
    - Pattern-based function recognition
    - Built-in signatures for common libraries
    - Custom signature support
    - Multiple architecture support (x86/x64)
    
    Usage:
        identifier = FunctionIdentifier()
        result = identifier.identify(code_bytes, base_address=0x401000)
        
        for func in result.identified:
            print(f"{func.address:08X}: {func.name}")
    """
    
    def __init__(self, arch: str = 'x86'):
        self._arch = arch
        self._signatures: List[FunctionSignature] = []
        self._load_default_signatures()
    
    def _load_default_signatures(self):
        """Load built-in signatures."""
        if self._arch == 'x64':
            self._signatures.extend(CRT_SIGNATURES_X64)
        else:
            self._signatures.extend(CRT_SIGNATURES_X86)
        
        self._signatures.extend(CRYPTO_SIGNATURES)
        self._signatures.extend(COMPRESSION_SIGNATURES)
    
    def add_signature(self, sig: FunctionSignature):
        """Add a custom signature."""
        self._signatures.append(sig)
    
    def add_signatures_from_json(self, json_path: str):
        """Load signatures from JSON file."""
        try:
            with open(json_path, 'r') as f:
                data = json.load(f)
            
            for sig_data in data.get('signatures', []):
                sig = FunctionSignature(
                    name=sig_data['name'],
                    library=sig_data['library'],
                    pattern=bytes.fromhex(sig_data['pattern']),
                    mask=bytes.fromhex(sig_data.get('mask', 'FF' * len(sig_data['pattern']) // 2)),
                    size_hint=sig_data.get('size', 0)
                )
                self._signatures.append(sig)
                
        except Exception as e:
            logger.error(f"Failed to load signatures: {e}")
    
    def identify(self, code: bytes, base_address: int = 0,
                 function_starts: List[int] = None) -> IdentificationResult:
        """
        Identify functions in code.
        
        Args:
            code: Code bytes to analyze
            base_address: Base address for the code
            function_starts: Optional list of known function start addresses
            
        Returns:
            IdentificationResult with identified functions
        """
        identified = []
        libraries_detected = set()
        
        # If function starts not provided, find them
        if function_starts is None:
            function_starts = self._find_function_starts(code, base_address)
        
        # Try to identify each function
        for func_addr in function_starts:
            offset = func_addr - base_address
            if offset < 0 or offset >= len(code):
                continue
            
            func_data = code[offset:offset + 64]  # First 64 bytes
            
            # Try each signature
            best_match = None
            best_confidence = 0.0
            
            for sig in self._signatures:
                if sig.matches(func_data):
                    # Calculate confidence based on pattern length
                    confidence = min(1.0, len(sig.pattern) / 16.0)
                    
                    if confidence > best_confidence:
                        best_confidence = confidence
                        best_match = sig
            
            if best_match and best_confidence >= 0.5:
                identified.append(IdentifiedFunction(
                    address=func_addr,
                    name=best_match.name,
                    library=best_match.library,
                    confidence=best_confidence,
                    signature=best_match,
                    size=best_match.size_hint
                ))
                libraries_detected.add(best_match.library)
        
        return IdentificationResult(
            identified=identified,
            unidentified_count=len(function_starts) - len(identified),
            libraries_detected=libraries_detected,
            total_functions=len(function_starts)
        )
    
    def _find_function_starts(self, code: bytes, base_address: int) -> List[int]:
        """Find potential function start addresses."""
        starts = []
        
        # Common function prologue patterns
        prologues = [
            bytes([0x55, 0x8B, 0xEC]),           # push ebp; mov ebp, esp
            bytes([0x55, 0x89, 0xE5]),           # push ebp; mov ebp, esp (alternative)
            bytes([0x8B, 0xFF]),                  # mov edi, edi (hotpatch)
            bytes([0x48, 0x89, 0x5C, 0x24]),     # x64: mov [rsp+X], rbx
            bytes([0x48, 0x83, 0xEC]),           # x64: sub rsp, X
            bytes([0x40, 0x53]),                  # x64: push rbx
            bytes([0x56]),                        # push esi
            bytes([0x57]),                        # push edi
        ]
        
        for i in range(len(code) - 3):
            for prologue in prologues:
                if code[i:i+len(prologue)] == prologue:
                    starts.append(base_address + i)
                    break
        
        return sorted(set(starts))
    
    def scan_for_library(self, code: bytes, library: str, 
                        base_address: int = 0) -> List[IdentifiedFunction]:
        """Scan specifically for a library's functions."""
        lib_sigs = [s for s in self._signatures if s.library == library]
        results = []
        
        for i in range(len(code) - 8):
            for sig in lib_sigs:
                if sig.matches(code[i:i+len(sig.pattern)+8]):
                    results.append(IdentifiedFunction(
                        address=base_address + i,
                        name=sig.name,
                        library=sig.library,
                        confidence=0.8,
                        signature=sig
                    ))
        
        return results
    
    def create_signature(self, name: str, library: str, 
                        func_bytes: bytes, wildcard_positions: List[int] = None) -> FunctionSignature:
        """Create a signature from function bytes."""
        pattern = func_bytes[:32]  # Use first 32 bytes
        mask = bytearray([0xFF] * len(pattern))
        
        if wildcard_positions:
            for pos in wildcard_positions:
                if pos < len(mask):
                    mask[pos] = 0x00
        
        return FunctionSignature(
            name=name,
            library=library,
            pattern=pattern,
            mask=bytes(mask),
            size_hint=len(func_bytes)
        )
    
    def get_statistics(self) -> Dict:
        """Get signature database statistics."""
        libs = {}
        for sig in self._signatures:
            libs[sig.library] = libs.get(sig.library, 0) + 1
        
        return {
            "total_signatures": len(self._signatures),
            "libraries": libs,
            "architecture": self._arch
        }
    
    def export_signatures(self, json_path: str):
        """Export signatures to JSON file."""
        data = {
            "version": "1.0",
            "architecture": self._arch,
            "signatures": [
                {
                    "name": sig.name,
                    "library": sig.library,
                    "pattern": sig.pattern.hex(),
                    "mask": sig.mask.hex()
                }
                for sig in self._signatures
            ]
        }
        
        with open(json_path, 'w') as f:
            json.dump(data, f, indent=2)


def identify_functions(code: bytes, arch: str = 'x86', 
                       base_address: int = 0) -> IdentificationResult:
    """Convenience function to identify functions."""
    identifier = FunctionIdentifier(arch=arch)
    return identifier.identify(code, base_address)


