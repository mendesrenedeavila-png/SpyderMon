"""
PE File Analyzer - Complete Windows PE (Portable Executable) analysis
Extracts all available metadata, security features, hashes, and more
"""

import hashlib
import os
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from loguru import logger

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False
    logger.warning("pefile não instalado - análise PE desabilitada")


@dataclass
class ImportEntry:
    """Represents an imported function."""
    dll: str
    function: str
    ordinal: Optional[int] = None
    address: int = 0


@dataclass
class ExportEntry:
    """Represents an exported function."""
    name: str
    ordinal: int
    address: int


@dataclass 
class SectionInfo:
    """Information about a PE section."""
    name: str
    virtual_address: int
    virtual_size: int
    raw_size: int
    characteristics: List[str]
    entropy: float = 0.0


@dataclass
class VersionInfo:
    """File version information."""
    file_version: str = ""
    product_version: str = ""
    company_name: str = ""
    product_name: str = ""
    file_description: str = ""
    original_filename: str = ""
    internal_name: str = ""
    legal_copyright: str = ""
    legal_trademarks: str = ""
    language: str = ""


@dataclass
class SecurityInfo:
    """Security features of the PE."""
    aslr: bool = False
    dep: bool = False
    seh: bool = False
    cfg: bool = False
    authenticode: bool = False
    high_entropy_va: bool = False
    force_integrity: bool = False
    nx_compat: bool = True


@dataclass
class HashInfo:
    """File hash information."""
    md5: str = ""
    sha1: str = ""
    sha256: str = ""
    imphash: str = ""
    rich_hash: str = ""


@dataclass
class DebugInfo:
    """Debug information."""
    pdb_path: str = ""
    debug_type: str = ""
    timestamp: Optional[datetime] = None
    guid: str = ""
    age: int = 0


@dataclass
class CertificateInfo:
    """Digital certificate information."""
    is_signed: bool = False
    signer: str = ""
    issuer: str = ""
    serial: str = ""
    valid_from: str = ""
    valid_to: str = ""
    is_valid: bool = False


@dataclass
class TLSInfo:
    """TLS (Thread Local Storage) callback information."""
    has_tls: bool = False
    callbacks: List[int] = field(default_factory=list)
    address_of_index: int = 0
    address_of_callbacks: int = 0


@dataclass
class OverlayInfo:
    """Overlay data information."""
    has_overlay: bool = False
    offset: int = 0
    size: int = 0


@dataclass
class ResourceInfo:
    """Resource information."""
    icons: int = 0
    dialogs: int = 0
    strings: int = 0
    manifests: int = 0
    total_resources: int = 0
    manifest_content: str = ""


@dataclass
class PEAnalysis:
    """Complete PE file analysis result."""
    file_path: str
    file_size: int
    file_type: str
    architecture: str
    timestamp: datetime
    
    # Headers
    entry_point: int = 0
    image_base: int = 0
    subsystem: str = ""
    linker_version: str = ""
    
    # Sections
    sections: List[SectionInfo] = field(default_factory=list)
    
    # Imports/Exports
    imports: List[ImportEntry] = field(default_factory=list)
    exports: List[ExportEntry] = field(default_factory=list)
    imported_dlls: List[str] = field(default_factory=list)
    
    # Extended info
    version_info: VersionInfo = field(default_factory=VersionInfo)
    security_info: SecurityInfo = field(default_factory=SecurityInfo)
    hash_info: HashInfo = field(default_factory=HashInfo)
    debug_info: DebugInfo = field(default_factory=DebugInfo)
    certificate_info: CertificateInfo = field(default_factory=CertificateInfo)
    tls_info: TLSInfo = field(default_factory=TLSInfo)
    overlay_info: OverlayInfo = field(default_factory=OverlayInfo)
    resource_info: ResourceInfo = field(default_factory=ResourceInfo)
    
    # Legacy fields
    is_signed: bool = False
    is_packed: bool = False
    has_debug_info: bool = False
    
    # Strings of interest
    interesting_strings: List[str] = field(default_factory=list)
    
    # Warnings/anomalies
    warnings: List[str] = field(default_factory=list)
    
    def to_dict(self) -> Dict:
        return {
            "file_path": self.file_path,
            "file_size": self.file_size,
            "file_type": self.file_type,
            "architecture": self.architecture,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "entry_point": hex(self.entry_point),
            "image_base": hex(self.image_base),
            "subsystem": self.subsystem,
            "sections_count": len(self.sections),
            "imports_count": len(self.imports),
            "exports_count": len(self.exports),
            "imported_dlls": self.imported_dlls,
            "hashes": {
                "md5": self.hash_info.md5,
                "sha256": self.hash_info.sha256,
                "imphash": self.hash_info.imphash
            },
            "security": {
                "aslr": self.security_info.aslr,
                "dep": self.security_info.dep,
                "cfg": self.security_info.cfg
            },
            "is_signed": self.is_signed,
            "is_packed": self.is_packed,
            "warnings": self.warnings
        }


# Suspicious API categories
SUSPICIOUS_APIS = {
    "process_injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "NtCreateThreadEx", "RtlCreateUserThread", "QueueUserAPC",
        "SetThreadContext", "NtUnmapViewOfSection"
    ],
    "persistence": [
        "RegSetValueEx", "RegCreateKeyEx", "CreateService",
        "StartService", "SetWindowsHookEx"
    ],
    "evasion": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent",
        "NtQueryInformationProcess", "GetTickCount", "QueryPerformanceCounter",
        "VirtualProtect", "VirtualProtectEx"
    ],
    "network": [
        "InternetOpen", "InternetConnect", "HttpOpenRequest",
        "URLDownloadToFile", "WinHttpOpen", "socket", "connect", "send", "recv"
    ],
    "file_operations": [
        "CreateFile", "WriteFile", "DeleteFile", "MoveFile",
        "CopyFile", "FindFirstFile"
    ],
    "crypto": [
        "CryptEncrypt", "CryptDecrypt", "CryptAcquireContext",
        "CryptGenRandom", "CryptHashData"
    ],
    "keylogging": [
        "GetAsyncKeyState", "GetKeyState", "GetKeyboardState",
        "SetWindowsHookEx"
    ]
}


class PEAnalyzer:
    """Complete analyzer for Windows PE files."""
    
    def __init__(self):
        self._cached_analysis: Dict[str, PEAnalysis] = {}
    
    def analyze(self, file_path: str) -> Optional[PEAnalysis]:
        """Perform complete analysis of a PE file."""
        if not HAS_PEFILE:
            logger.error("pefile não disponível")
            return None
        
        # Check cache
        if file_path in self._cached_analysis:
            return self._cached_analysis[file_path]
        
        try:
            path = Path(file_path)
            if not path.exists():
                logger.error(f"Arquivo não encontrado: {file_path}")
                return None
            
            logger.info(f"Analyzing PE: {file_path}")
            
            pe = pefile.PE(file_path)
            
            # Basic info
            analysis = PEAnalysis(
                file_path=file_path,
                file_size=path.stat().st_size,
                file_type=self._get_file_type(pe),
                architecture=self._get_architecture(pe),
                timestamp=self._get_timestamp(pe),
                entry_point=pe.OPTIONAL_HEADER.AddressOfEntryPoint,
                image_base=pe.OPTIONAL_HEADER.ImageBase,
                subsystem=self._get_subsystem(pe),
                linker_version=f"{pe.OPTIONAL_HEADER.MajorLinkerVersion}.{pe.OPTIONAL_HEADER.MinorLinkerVersion}"
            )
            
            # Sections
            analysis.sections = self._analyze_sections(pe)
            
            # Imports/Exports
            analysis.imports, analysis.imported_dlls = self._analyze_imports(pe)
            analysis.exports = self._analyze_exports(pe)
            
            # Extended analysis
            analysis.hash_info = self._calculate_hashes(file_path, pe)
            analysis.version_info = self._get_version_info(pe)
            analysis.security_info = self._get_security_info(pe)
            analysis.debug_info = self._get_debug_info(pe)
            analysis.certificate_info = self._get_certificate_info(pe)
            analysis.tls_info = self._get_tls_info(pe)
            analysis.overlay_info = self._get_overlay_info(pe)
            analysis.resource_info = self._get_resource_info(pe)
            
            # Legacy fields
            analysis.is_signed = analysis.certificate_info.is_signed
            analysis.is_packed = self._check_packed(analysis.sections)
            analysis.has_debug_info = bool(analysis.debug_info.pdb_path)
            
            # Strings
            analysis.interesting_strings = self._find_interesting_strings(pe)
            
            # Warnings
            analysis.warnings = self._generate_warnings(analysis)
            
            pe.close()
            
            # Cache
            self._cached_analysis[file_path] = analysis
            
            return analysis
            
        except pefile.PEFormatError as e:
            logger.error(f"Formato PE inválido: {e}")
            return None
        except Exception as e:
            logger.error(f"Error analyzing PE: {e}")
            return None
    
    def _get_file_type(self, pe) -> str:
        """Determine file type."""
        if pe.is_dll():
            return "DLL"
        elif pe.is_driver():
            return "SYS"
        elif pe.is_exe():
            return "EXE"
        return "UNKNOWN"
    
    def _get_architecture(self, pe) -> str:
        """Get target architecture."""
        machine = pe.FILE_HEADER.Machine
        archs = {
            0x014c: "x86 (32-bit)",
            0x8664: "x64 (64-bit)",
            0x01c4: "ARM",
            0xaa64: "ARM64"
        }
        return archs.get(machine, f"Unknown (0x{machine:04x})")
    
    def _get_timestamp(self, pe) -> Optional[datetime]:
        """Get compilation timestamp."""
        try:
            timestamp = pe.FILE_HEADER.TimeDateStamp
            return datetime.fromtimestamp(timestamp)
        except:
            return None
    
    def _get_subsystem(self, pe) -> str:
        """Get Windows subsystem."""
        subsystem = pe.OPTIONAL_HEADER.Subsystem
        subsystems = {
            0: "Unknown", 1: "Native", 2: "Windows GUI",
            3: "Windows Console", 5: "OS/2 Console",
            7: "POSIX Console", 9: "Windows CE GUI",
            10: "EFI Application", 11: "EFI Boot Driver",
            12: "EFI Runtime Driver", 13: "EFI ROM", 14: "Xbox"
        }
        return subsystems.get(subsystem, f"Unknown ({subsystem})")
    
    def _analyze_sections(self, pe) -> List[SectionInfo]:
        """Analyze PE sections."""
        sections = []
        for section in pe.sections:
            name = section.Name.decode('utf-8', errors='replace').rstrip('\x00')
            chars = []
            if section.Characteristics & 0x20:
                chars.append("CODE")
            if section.Characteristics & 0x40:
                chars.append("INITIALIZED_DATA")
            if section.Characteristics & 0x80:
                chars.append("UNINITIALIZED_DATA")
            if section.Characteristics & 0x20000000:
                chars.append("EXECUTE")
            if section.Characteristics & 0x40000000:
                chars.append("READ")
            if section.Characteristics & 0x80000000:
                chars.append("WRITE")
            
            sections.append(SectionInfo(
                name=name,
                virtual_address=section.VirtualAddress,
                virtual_size=section.Misc_VirtualSize,
                raw_size=section.SizeOfRawData,
                characteristics=chars,
                entropy=section.get_entropy()
            ))
        return sections
    
    def _analyze_imports(self, pe) -> tuple:
        """Analyze imported functions."""
        imports = []
        dlls = []
        
        if hasattr(pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode('utf-8', errors='replace')
                dlls.append(dll_name)
                
                for imp in entry.imports:
                    func_name = imp.name.decode('utf-8', errors='replace') if imp.name else None
                    imports.append(ImportEntry(
                        dll=dll_name,
                        function=func_name or f"Ordinal_{imp.ordinal}",
                        ordinal=imp.ordinal,
                        address=imp.address or 0
                    ))
        return imports, dlls
    
    def _analyze_exports(self, pe) -> List[ExportEntry]:
        """Analyze exported functions."""
        exports = []
        if hasattr(pe, 'DIRECTORY_ENTRY_EXPORT'):
            for exp in pe.DIRECTORY_ENTRY_EXPORT.symbols:
                name = exp.name.decode('utf-8', errors='replace') if exp.name else f"Ordinal_{exp.ordinal}"
                exports.append(ExportEntry(
                    name=name,
                    ordinal=exp.ordinal,
                    address=exp.address or 0
                ))
        return exports
    
    def _calculate_hashes(self, file_path: str, pe) -> HashInfo:
        """Calculate file hashes."""
        hash_info = HashInfo()
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
                hash_info.md5 = hashlib.md5(data).hexdigest()
                hash_info.sha1 = hashlib.sha1(data).hexdigest()
                hash_info.sha256 = hashlib.sha256(data).hexdigest()
            
            # Import hash
            hash_info.imphash = pe.get_imphash() or ""
            
            # Rich header hash
            try:
                rich_data = pe.get_rich_header_hash()
                if rich_data:
                    hash_info.rich_hash = hashlib.md5(bytes(rich_data)).hexdigest()
            except:
                pass
                
        except Exception as e:
            logger.warning(f"Error calculating hashes: {e}")
        
        return hash_info
    
    def _get_version_info(self, pe) -> VersionInfo:
        """Extract version information from PE."""
        info = VersionInfo()
        
        if not hasattr(pe, 'VS_FIXEDFILEINFO') and not hasattr(pe, 'FileInfo'):
            return info
        
        try:
            # Fixed file info
            if hasattr(pe, 'VS_FIXEDFILEINFO'):
                ffi = pe.VS_FIXEDFILEINFO[0]
                info.file_version = f"{ffi.FileVersionMS >> 16}.{ffi.FileVersionMS & 0xFFFF}.{ffi.FileVersionLS >> 16}.{ffi.FileVersionLS & 0xFFFF}"
                info.product_version = f"{ffi.ProductVersionMS >> 16}.{ffi.ProductVersionMS & 0xFFFF}.{ffi.ProductVersionLS >> 16}.{ffi.ProductVersionLS & 0xFFFF}"
            
            # String file info
            if hasattr(pe, 'FileInfo'):
                for fileinfo in pe.FileInfo:
                    for item in fileinfo:
                        if hasattr(item, 'StringTable'):
                            for st in item.StringTable:
                                for entry in st.entries.items():
                                    key = entry[0].decode('utf-8', errors='replace')
                                    value = entry[1].decode('utf-8', errors='replace') if entry[1] else ""
                                    
                                    if key == 'CompanyName':
                                        info.company_name = value
                                    elif key == 'ProductName':
                                        info.product_name = value
                                    elif key == 'FileDescription':
                                        info.file_description = value
                                    elif key == 'OriginalFilename':
                                        info.original_filename = value
                                    elif key == 'InternalName':
                                        info.internal_name = value
                                    elif key == 'LegalCopyright':
                                        info.legal_copyright = value
                                    elif key == 'LegalTrademarks':
                                        info.legal_trademarks = value
        except Exception as e:
            logger.warning(f"Error extracting version info: {e}")
        
        return info
    
    def _get_security_info(self, pe) -> SecurityInfo:
        """Extract security feature information."""
        info = SecurityInfo()
        
        try:
            dll_chars = pe.OPTIONAL_HEADER.DllCharacteristics
            
            # ASLR (Dynamic Base)
            info.aslr = bool(dll_chars & 0x0040)
            
            # DEP/NX Compat
            info.dep = bool(dll_chars & 0x0100)
            info.nx_compat = info.dep
            
            # No SEH
            info.seh = not bool(dll_chars & 0x0400)
            
            # Control Flow Guard
            info.cfg = bool(dll_chars & 0x4000)
            
            # High Entropy VA
            info.high_entropy_va = bool(dll_chars & 0x0020)
            
            # Force Integrity
            info.force_integrity = bool(dll_chars & 0x0080)
            
            # Authenticode signature
            info.authenticode = hasattr(pe, 'DIRECTORY_ENTRY_SECURITY')
            
        except Exception as e:
            logger.warning(f"Error extracting security info: {e}")
        
        return info
    
    def _get_debug_info(self, pe) -> DebugInfo:
        """Extract debug information."""
        info = DebugInfo()
        
        if not hasattr(pe, 'DIRECTORY_ENTRY_DEBUG'):
            return info
        
        try:
            for entry in pe.DIRECTORY_ENTRY_DEBUG:
                if hasattr(entry, 'entry'):
                    debug_entry = entry.entry
                    
                    # Debug type
                    debug_types = {
                        1: "COFF", 2: "CODEVIEW", 3: "FPO",
                        4: "MISC", 5: "EXCEPTION", 6: "FIXUP",
                        9: "BORLAND", 10: "BBT"
                    }
                    info.debug_type = debug_types.get(entry.struct.Type, f"Unknown ({entry.struct.Type})")
                    
                    # Timestamp
                    try:
                        info.timestamp = datetime.fromtimestamp(entry.struct.TimeDateStamp)
                    except:
                        pass
                    
                    # PDB path (CodeView)
                    if hasattr(debug_entry, 'PdbFileName'):
                        info.pdb_path = debug_entry.PdbFileName.decode('utf-8', errors='replace').rstrip('\x00')
                    
                    # GUID
                    if hasattr(debug_entry, 'Signature_Data1'):
                        info.guid = f"{debug_entry.Signature_Data1:08X}-{debug_entry.Signature_Data2:04X}-{debug_entry.Signature_Data3:04X}"
                    
                    # Age
                    if hasattr(debug_entry, 'Age'):
                        info.age = debug_entry.Age
                    
                    break  # Usually just want the first one
                    
        except Exception as e:
            logger.warning(f"Error extracting debug info: {e}")
        
        return info
    
    def _get_certificate_info(self, pe) -> CertificateInfo:
        """Extract certificate information."""
        info = CertificateInfo()
        
        info.is_signed = hasattr(pe, 'DIRECTORY_ENTRY_SECURITY')
        
        # Note: Full certificate parsing requires external tools like signify or pyopenssl
        # pefile only tells us if a signature exists, not its contents
        
        return info
    
    def _get_tls_info(self, pe) -> TLSInfo:
        """Extract TLS callback information."""
        info = TLSInfo()
        
        if not hasattr(pe, 'DIRECTORY_ENTRY_TLS'):
            return info
        
        try:
            tls = pe.DIRECTORY_ENTRY_TLS.struct
            info.has_tls = True
            info.address_of_index = tls.AddressOfIndex
            info.address_of_callbacks = tls.AddressOfCallBacks
            
            # Get callbacks
            if tls.AddressOfCallBacks:
                callbacks = pe.DIRECTORY_ENTRY_TLS.callbacks or []
                info.callbacks = [cb for cb in callbacks if cb]
                
        except Exception as e:
            logger.warning(f"Error extracting TLS info: {e}")
        
        return info
    
    def _get_overlay_info(self, pe) -> OverlayInfo:
        """Extract overlay data information."""
        info = OverlayInfo()
        
        try:
            overlay_offset = pe.get_overlay_data_start_offset()
            if overlay_offset:
                info.has_overlay = True
                info.offset = overlay_offset
                info.size = os.path.getsize(pe.__file__) - overlay_offset
        except Exception as e:
            logger.warning(f"Error extracting overlay info: {e}")
        
        return info
    
    def _get_resource_info(self, pe) -> ResourceInfo:
        """Extract resource information."""
        info = ResourceInfo()
        
        if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
            return info
        
        def count_resources(entry, level=0):
            count = 0
            icons = 0
            dialogs = 0
            strings = 0
            manifests = 0
            manifest_data = ""
            
            if hasattr(entry, 'directory'):
                for res in entry.directory.entries:
                    c, i, d, s, m, md = count_resources(res, level + 1)
                    count += c
                    icons += i
                    dialogs += d
                    strings += s
                    manifests += m
                    if md:
                        manifest_data = md
            else:
                count = 1
                # Check type at root level
                if level == 1:
                    res_type = entry.struct.Id if hasattr(entry, 'struct') else 0
                    if res_type == 3:  # RT_ICON
                        icons = 1
                    elif res_type == 5:  # RT_DIALOG
                        dialogs = 1
                    elif res_type == 6:  # RT_STRING
                        strings = 1
                    elif res_type == 24:  # RT_MANIFEST
                        manifests = 1
                        # Try to extract manifest
                        try:
                            if hasattr(entry, 'data') and hasattr(entry.data, 'struct'):
                                offset = entry.data.struct.OffsetToData
                                size = entry.data.struct.Size
                                manifest_data = pe.get_memory_mapped_image()[offset:offset+size].decode('utf-8', errors='replace')
                        except:
                            pass
            
            return count, icons, dialogs, strings, manifests, manifest_data
        
        try:
            for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                c, i, d, s, m, md = count_resources(entry)
                info.total_resources += c
                info.icons += i
                info.dialogs += d
                info.strings += s
                info.manifests += m
                if md:
                    info.manifest_content = md
        except Exception as e:
            logger.warning(f"Error extracting resource info: {e}")
        
        return info
    
    def _check_packed(self, sections: List[SectionInfo]) -> bool:
        """Check if PE appears to be packed."""
        for section in sections:
            if section.entropy > 7.0:
                return True
            if section.name.upper() in ['UPX0', 'UPX1', 'UPX2', '.MPRESS', 'ASPack', '.petite']:
                return True
        return False
    
    def _find_interesting_strings(self, pe) -> List[str]:
        """Find interesting strings in PE."""
        strings = []
        try:
            data = pe.__data__
            current = []
            for i in range(len(data)):
                byte = data[i]
                byte_val = byte if isinstance(byte, int) else ord(byte)
                
                if 32 <= byte_val <= 126:
                    current.append(chr(byte_val))
                else:
                    if len(current) >= 8:
                        s = ''.join(current)
                        if self._is_interesting_string(s):
                            strings.append(s)
                            if len(strings) >= 50:
                                break
                    current = []
        except Exception as e:
            logger.warning(f"Error extracting strings: {e}")
        return strings
    
    def _is_interesting_string(self, s: str) -> bool:
        """Check if a string is interesting."""
        s_lower = s.lower()
        keywords = [
            'http://', 'https://', 'hkey_', 'software\\',
            'c:\\', 'windows\\', 'cmd.exe', 'powershell',
            'password', 'encrypt', 'decrypt', '.dll', '.exe',
            'select ', 'insert ', 'update ', 'delete '
        ]
        return any(kw in s_lower for kw in keywords)
    
    def _generate_warnings(self, analysis: PEAnalysis) -> List[str]:
        """Generate security warnings."""
        warnings = []
        
        # Suspicious APIs
        suspicious_found = {}
        for imp in analysis.imports:
            for category, apis in SUSPICIOUS_APIS.items():
                if imp.function in apis:
                    if category not in suspicious_found:
                        suspicious_found[category] = []
                    suspicious_found[category].append(imp.function)
        
        for category, apis in suspicious_found.items():
            warnings.append(f"⚠️ Suspicious APIs ({category}): {', '.join(apis[:3])}")
        
        # Security features
        if not analysis.security_info.aslr:
            warnings.append("🔓 ASLR desabilitado - endereços previsíveis")
        if not analysis.security_info.dep:
            warnings.append("🔓 DEP/NX desabilitado - código executável em dados")
        if not analysis.security_info.cfg:
            warnings.append("🔓 CFG desabilitado - vulnerável a ROP")
        
        # Packing
        if analysis.is_packed:
            warnings.append("🔒 Executável parece estar empacotado/cifrado")
        
        # High entropy sections
        for section in analysis.sections:
            if section.entropy > 7.5:
                warnings.append(f"📊 Seção '{section.name}' with high entropy ({section.entropy:.2f})")
        
        # Writable+executable
        for section in analysis.sections:
            if "WRITE" in section.characteristics and "EXECUTE" in section.characteristics:
                warnings.append(f"⚠️ Seção '{section.name}' é gravável e executável")
        
        # Not signed
        if not analysis.is_signed:
            warnings.append("📝 Executável não está assinado digitalmente")
        
        # TLS callbacks
        if analysis.tls_info.has_tls and analysis.tls_info.callbacks:
            warnings.append(f"🔔 TLS callbacks detected: {len(analysis.tls_info.callbacks)} callback(s)")
        
        # Overlay
        if analysis.overlay_info.has_overlay:
            warnings.append(f"📎 Overlay detected: {analysis.overlay_info.size} bytes")
        
        return warnings
    
    def get_suspicious_apis(self, analysis: PEAnalysis) -> Dict[str, List[str]]:
        """Get categorized suspicious APIs."""
        result = {}
        for imp in analysis.imports:
            for category, apis in SUSPICIOUS_APIS.items():
                if imp.function in apis:
                    if category not in result:
                        result[category] = []
                    result[category].append(f"{imp.dll}!{imp.function}")
        return result
    
    def clear_cache(self):
        """Clear analysis cache."""
        self._cached_analysis.clear()


