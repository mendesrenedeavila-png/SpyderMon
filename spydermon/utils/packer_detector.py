"""
Packer/Crypter Detector - Identify packed or encrypted executables
Detects common packers through section analysis, entropy, and signatures
"""

import math
import os
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from loguru import logger

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


class PackerType(Enum):
    """Types of packers/protectors."""
    PACKER = "Packer"
    CRYPTER = "Crypter"
    PROTECTOR = "Protector"
    OBFUSCATOR = "Obfuscator"
    INSTALLER = "Installer"
    UNKNOWN = "Unknown"


@dataclass
class PackerSignature:
    """Signature for detecting a packer."""
    name: str
    packer_type: PackerType
    section_names: List[str] = field(default_factory=list)
    ep_section: str = ""
    ep_bytes: bytes = b""
    min_entropy: float = 0.0
    description: str = ""
    unpacker_hint: str = ""


@dataclass
class SectionInfo:
    """Information about a PE section."""
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    entropy: float
    characteristics: int
    is_executable: bool
    is_writable: bool
    is_empty: bool
    
    @property
    def is_suspicious(self) -> bool:
        """Check if section has suspicious characteristics."""
        # Executable and writable = suspicious
        if self.is_executable and self.is_writable:
            return True
        # Very high entropy = likely packed/encrypted
        if self.entropy > 7.5:
            return True
        # Empty section with execute permission
        if self.is_empty and self.is_executable:
            return True
        return False


@dataclass
class PackerDetectionResult:
    """Result of packer detection."""
    detected: bool
    packer_name: str = ""
    packer_type: PackerType = PackerType.UNKNOWN
    confidence: float = 0.0  # 0.0 to 1.0
    indicators: List[str] = field(default_factory=list)
    sections: List[SectionInfo] = field(default_factory=list)
    average_entropy: float = 0.0
    entry_point_section: str = ""
    unpacker_hint: str = ""
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    def to_dict(self) -> dict:
        return {
            "detected": self.detected,
            "packer_name": self.packer_name,
            "packer_type": self.packer_type.value,
            "confidence": self.confidence,
            "indicators": self.indicators,
            "average_entropy": self.average_entropy,
            "entry_point_section": self.entry_point_section,
            "unpacker_hint": self.unpacker_hint
        }


# Known packer signatures
PACKER_SIGNATURES: List[PackerSignature] = [
    # UPX
    PackerSignature(
        name="UPX",
        packer_type=PackerType.PACKER,
        section_names=["UPX0", "UPX1", "UPX2", ".UPX0", ".UPX1"],
        ep_section="UPX1",
        ep_bytes=b"\x60\xBE",  # PUSHAD; MOV ESI
        description="Ultimate Packer for eXecutables",
        unpacker_hint="upx -d <file>"
    ),
    # ASPack
    PackerSignature(
        name="ASPack",
        packer_type=PackerType.PACKER,
        section_names=[".aspack", ".adata", ".ASPack"],
        ep_bytes=b"\x60\xE8\x00\x00\x00\x00",
        description="ASPack packer",
        unpacker_hint="Use AspackDie or manual unpacking"
    ),
    # Themida/WinLicense
    PackerSignature(
        name="Themida/WinLicense",
        packer_type=PackerType.PROTECTOR,
        section_names=[".themida", ".winlice", "WinLicen"],
        min_entropy=7.0,
        description="Themida/WinLicense protector by Oreans",
        unpacker_hint="Complex - requires manual analysis or specific tools"
    ),
    # VMProtect
    PackerSignature(
        name="VMProtect",
        packer_type=PackerType.PROTECTOR,
        section_names=[".vmp0", ".vmp1", ".vmp2", "VMP0", "VMP1"],
        min_entropy=7.0,
        description="VMProtect code virtualizer",
        unpacker_hint="Virtualized code - very difficult to unpack"
    ),
    # MPRESS
    PackerSignature(
        name="MPRESS",
        packer_type=PackerType.PACKER,
        section_names=[".MPRESS1", ".MPRESS2", "MPRESS1", "MPRESS2"],
        description="MPRESS packer",
        unpacker_hint="Use generic unpacker or OllyDbg"
    ),
    # PECompact
    PackerSignature(
        name="PECompact",
        packer_type=PackerType.PACKER,
        section_names=["pec1", "pec2", "PEC2", "pec"],
        description="PECompact packer",
        unpacker_hint="Use PECompact unpacker"
    ),
    # Enigma Protector
    PackerSignature(
        name="Enigma Protector",
        packer_type=PackerType.PROTECTOR,
        section_names=[".enigma1", ".enigma2", "enigma"],
        description="Enigma Protector",
        unpacker_hint="Use Enigma Virtual Box Unpacker"
    ),
    # Obsidium
    PackerSignature(
        name="Obsidium",
        packer_type=PackerType.PROTECTOR,
        section_names=[".obsidiu", "obsidium"],
        min_entropy=7.0,
        description="Obsidium protector",
        unpacker_hint="Requires manual unpacking"
    ),
    # Armadillo
    PackerSignature(
        name="Armadillo",
        packer_type=PackerType.PROTECTOR,
        section_names=[".text1", ".adata", ".pdata"],
        description="Armadillo protector (Silicon Realms)",
        unpacker_hint="Use ArmaGeddon or manual unpacking"
    ),
    # ExeCryptor
    PackerSignature(
        name="ExeCryptor",
        packer_type=PackerType.CRYPTER,
        section_names=[".execry", "execrypt"],
        min_entropy=7.5,
        description="ExeCryptor",
        unpacker_hint="Requires manual unpacking"
    ),
    # Petite
    PackerSignature(
        name="Petite",
        packer_type=PackerType.PACKER,
        section_names=[".petite", "petite"],
        ep_bytes=b"\xB8\x00\x00\x00\x00\x66\x9C\x60",
        description="Petite packer",
        unpacker_hint="Use un-petite or generic unpacker"
    ),
    # FSG
    PackerSignature(
        name="FSG",
        packer_type=PackerType.PACKER,
        section_names=["FSG!"],
        ep_bytes=b"\x87\x25",
        description="Fast Small Good packer",
        unpacker_hint="Use FSG unpacker"
    ),
    # MEW
    PackerSignature(
        name="MEW",
        packer_type=PackerType.PACKER,
        section_names=["MEW", ".mew"],
        description="MEW packer",
        unpacker_hint="Use MEW unpacker"
    ),
    # NsPack
    PackerSignature(
        name="NsPack",
        packer_type=PackerType.PACKER,
        section_names=[".nsp0", ".nsp1", ".nsp2", "nsp0"],
        description="NsPack packer",
        unpacker_hint="Use NsUnpack or generic unpacker"
    ),
    # .NET Obfuscators
    PackerSignature(
        name="ConfuserEx",
        packer_type=PackerType.OBFUSCATOR,
        section_names=["Confuser"],
        description=".NET ConfuserEx obfuscator",
        unpacker_hint="Use de4dot -p cr"
    ),
    PackerSignature(
        name=".NET Reactor",
        packer_type=PackerType.OBFUSCATOR,
        section_names=["reactor", ".reacto"],
        description=".NET Reactor obfuscator",
        unpacker_hint="Use de4dot or .NET Reactor Slayer"
    ),
    # Installers
    PackerSignature(
        name="NSIS",
        packer_type=PackerType.INSTALLER,
        section_names=[".ndata", ".nsis"],
        description="Nullsoft Scriptable Install System",
        unpacker_hint="Use 7-Zip to extract"
    ),
    PackerSignature(
        name="Inno Setup",
        packer_type=PackerType.INSTALLER,
        section_names=[".idata"],
        description="Inno Setup installer",
        unpacker_hint="Use innounp to extract"
    ),
    PackerSignature(
        name="InstallShield",
        packer_type=PackerType.INSTALLER,
        section_names=[".ISDATA", "ISDATA"],
        description="InstallShield installer",
        unpacker_hint="Use InstallShield unpacker"
    ),
]


class PackerDetector:
    """
    Detect packers and crypters in PE files.
    
    Analyzes PE files for signs of packing/encryption:
    - Section name patterns
    - Entropy analysis
    - Entry point location
    - Known signatures
    
    Usage:
        detector = PackerDetector()
        result = detector.analyze("malware.exe")
        if result.detected:
            print(f"Detected: {result.packer_name}")
            print(f"Unpacker hint: {result.unpacker_hint}")
    """
    
    # Entropy thresholds
    HIGH_ENTROPY_THRESHOLD = 7.0
    VERY_HIGH_ENTROPY_THRESHOLD = 7.5
    PACKED_AVERAGE_ENTROPY = 6.5
    
    # Section characteristics
    IMAGE_SCN_MEM_EXECUTE = 0x20000000
    IMAGE_SCN_MEM_WRITE = 0x80000000
    IMAGE_SCN_CNT_CODE = 0x00000020
    
    def __init__(self):
        self._signatures = PACKER_SIGNATURES.copy()
    
    @property
    def available(self) -> bool:
        """Check if pefile is available."""
        return HAS_PEFILE
    
    def add_signature(self, signature: PackerSignature):
        """Add a custom packer signature."""
        self._signatures.append(signature)
    
    def analyze(self, file_path: str) -> PackerDetectionResult:
        """
        Analyze a PE file for packing indicators.
        
        Args:
            file_path: Path to the PE file
            
        Returns:
            PackerDetectionResult with detection details
        """
        if not HAS_PEFILE:
            logger.warning("pefile not installed")
            return PackerDetectionResult(detected=False, indicators=["pefile not available"])
        
        if not os.path.exists(file_path):
            return PackerDetectionResult(detected=False, indicators=[f"File not found: {file_path}"])
        
        try:
            pe = pefile.PE(file_path, fast_load=True)
            pe.parse_data_directories()
        except Exception as e:
            logger.error(f"Failed to parse PE: {e}")
            return PackerDetectionResult(detected=False, indicators=[f"Parse error: {str(e)}"])
        
        try:
            result = self._analyze_pe(pe, file_path)
            return result
        finally:
            pe.close()
    
    def analyze_bytes(self, data: bytes) -> PackerDetectionResult:
        """Analyze PE from bytes."""
        if not HAS_PEFILE:
            return PackerDetectionResult(detected=False)
        
        try:
            pe = pefile.PE(data=data, fast_load=True)
            pe.parse_data_directories()
            result = self._analyze_pe(pe)
            pe.close()
            return result
        except Exception as e:
            logger.error(f"Failed to analyze: {e}")
            return PackerDetectionResult(detected=False)
    
    def _analyze_pe(self, pe: 'pefile.PE', file_path: str = "") -> PackerDetectionResult:
        """Internal PE analysis."""
        indicators = []
        sections = []
        confidence = 0.0
        detected_packer = None
        
        # Analyze sections
        section_names = []
        total_entropy = 0.0
        high_entropy_count = 0
        
        for section in pe.sections:
            try:
                name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
            except:
                name = str(section.Name)
            
            section_names.append(name)
            
            # Calculate entropy
            entropy = self._calculate_entropy(section.get_data())
            total_entropy += entropy
            
            if entropy > self.HIGH_ENTROPY_THRESHOLD:
                high_entropy_count += 1
            
            # Check characteristics
            is_exec = bool(section.Characteristics & self.IMAGE_SCN_MEM_EXECUTE)
            is_write = bool(section.Characteristics & self.IMAGE_SCN_MEM_WRITE)
            is_empty = section.SizeOfRawData == 0
            
            sec_info = SectionInfo(
                name=name,
                virtual_address=section.VirtualAddress,
                virtual_size=section.Misc_VirtualSize,
                raw_size=section.SizeOfRawData,
                entropy=entropy,
                characteristics=section.Characteristics,
                is_executable=is_exec,
                is_writable=is_write,
                is_empty=is_empty
            )
            sections.append(sec_info)
            
            # Check for suspicious sections
            if sec_info.is_suspicious:
                if is_exec and is_write:
                    indicators.append(f"Section '{name}' is executable and writable (RWX)")
                    confidence += 0.1
                if entropy > self.VERY_HIGH_ENTROPY_THRESHOLD:
                    indicators.append(f"Section '{name}' has very high entropy: {entropy:.2f}")
                    confidence += 0.15
        
        # Average entropy
        avg_entropy = total_entropy / len(pe.sections) if pe.sections else 0.0
        
        if avg_entropy > self.PACKED_AVERAGE_ENTROPY:
            indicators.append(f"High average entropy: {avg_entropy:.2f}")
            confidence += 0.2
        
        # Check entry point section
        ep = pe.OPTIONAL_HEADER.AddressOfEntryPoint
        ep_section = self._get_section_by_rva(pe, ep)
        ep_section_name = ep_section.Name.decode('utf-8', errors='ignore').rstrip('\x00') if ep_section else "Unknown"
        
        # Entry point not in first section is suspicious
        if ep_section and pe.sections:
            first_section = pe.sections[0]
            if ep_section != first_section:
                indicators.append(f"Entry point in non-first section: {ep_section_name}")
                confidence += 0.1
        
        # Check for known packer signatures
        for sig in self._signatures:
            match_score = self._match_signature(pe, section_names, ep_section_name, sig, file_path)
            if match_score > 0.5:
                detected_packer = sig
                confidence = max(confidence, match_score)
                indicators.insert(0, f"Matched packer signature: {sig.name}")
                break
        
        # Additional heuristics
        
        # Few imports = likely packed
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            import_count = sum(len(entry.imports) for entry in pe.DIRECTORY_ENTRY_IMPORT)
            if import_count < 10:
                indicators.append(f"Very few imports ({import_count}) - likely packed")
                confidence += 0.15
            elif import_count < 25:
                indicators.append(f"Few imports ({import_count}) - possibly packed")
                confidence += 0.05
        else:
            indicators.append("No import table found - likely packed")
            confidence += 0.25
        
        # Check for overlay
        if file_path:
            try:
                file_size = os.path.getsize(file_path)
                pe_size = pe.OPTIONAL_HEADER.SizeOfHeaders
                for section in pe.sections:
                    if section.PointerToRawData and section.SizeOfRawData:
                        section_end = section.PointerToRawData + section.SizeOfRawData
                        pe_size = max(pe_size, section_end)
                
                overlay_size = file_size - pe_size
                if overlay_size > 1024:
                    indicators.append(f"Large overlay detected: {overlay_size} bytes")
                    confidence += 0.1
            except:
                pass
        
        # Cap confidence at 1.0
        confidence = min(confidence, 1.0)
        
        # Determine if packed
        detected = confidence >= 0.3 or detected_packer is not None
        
        return PackerDetectionResult(
            detected=detected,
            packer_name=detected_packer.name if detected_packer else ("Unknown Packer" if detected else ""),
            packer_type=detected_packer.packer_type if detected_packer else PackerType.UNKNOWN,
            confidence=confidence,
            indicators=indicators,
            sections=sections,
            average_entropy=avg_entropy,
            entry_point_section=ep_section_name,
            unpacker_hint=detected_packer.unpacker_hint if detected_packer else ""
        )
    
    def _match_signature(self, pe: 'pefile.PE', section_names: List[str], 
                         ep_section: str, sig: PackerSignature, file_path: str = "") -> float:
        """Match a packer signature against the PE."""
        score = 0.0
        matches = 0
        total_checks = 0
        
        # Check section names
        if sig.section_names:
            total_checks += 1
            for sec_name in sig.section_names:
                if any(sec_name.lower() in s.lower() for s in section_names):
                    matches += 1
                    score += 0.4
                    break
        
        # Check EP section
        if sig.ep_section:
            total_checks += 1
            if sig.ep_section.lower() in ep_section.lower():
                matches += 1
                score += 0.3
        
        # Check EP bytes
        if sig.ep_bytes and file_path:
            total_checks += 1
            try:
                ep_rva = pe.OPTIONAL_HEADER.AddressOfEntryPoint
                ep_offset = pe.get_offset_from_rva(ep_rva)
                with open(file_path, 'rb') as f:
                    f.seek(ep_offset)
                    ep_data = f.read(len(sig.ep_bytes))
                    if ep_data == sig.ep_bytes:
                        matches += 1
                        score += 0.3
            except:
                pass
        
        return score
    
    def _get_section_by_rva(self, pe: 'pefile.PE', rva: int) -> Optional['pefile.SectionStructure']:
        """Get section containing the RVA."""
        for section in pe.sections:
            if section.VirtualAddress <= rva < section.VirtualAddress + section.Misc_VirtualSize:
                return section
        return None
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0
        
        # Count byte frequencies
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        # Calculate entropy
        length = len(data)
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        
        return entropy
    
    def get_section_entropy_map(self, file_path: str) -> Dict[str, float]:
        """Get entropy for each section."""
        result = {}
        
        if not HAS_PEFILE:
            return result
        
        try:
            pe = pefile.PE(file_path, fast_load=True)
            for section in pe.sections:
                name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00')
                entropy = self._calculate_entropy(section.get_data())
                result[name] = entropy
            pe.close()
        except Exception as e:
            logger.error(f"Entropy analysis failed: {e}")
        
        return result
    
    def quick_check(self, file_path: str) -> Tuple[bool, str]:
        """
        Quick check if file is likely packed.
        
        Returns:
            Tuple of (is_packed, reason)
        """
        if not HAS_PEFILE:
            return False, "pefile not available"
        
        try:
            pe = pefile.PE(file_path, fast_load=True)
            
            # Check section names for known packers
            for section in pe.sections:
                name = section.Name.decode('utf-8', errors='ignore').rstrip('\x00').lower()
                for sig in self._signatures:
                    for sig_name in sig.section_names:
                        if sig_name.lower() in name:
                            pe.close()
                            return True, f"Detected: {sig.name}"
            
            # Quick entropy check on first code section
            for section in pe.sections:
                if section.Characteristics & self.IMAGE_SCN_CNT_CODE:
                    entropy = self._calculate_entropy(section.get_data())
                    pe.close()
                    if entropy > self.VERY_HIGH_ENTROPY_THRESHOLD:
                        return True, f"High entropy in code section: {entropy:.2f}"
                    return False, "Normal entropy"
            
            pe.close()
            return False, "No code section found"
            
        except Exception as e:
            return False, f"Error: {str(e)}"


