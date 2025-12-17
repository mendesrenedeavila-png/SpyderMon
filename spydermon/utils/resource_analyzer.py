"""
PE Resource Analyzer - Advanced extraction and analysis of PE resources
Supports nested PE files, droppers, and resource carving
"""

from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import struct
import hashlib
import io
from loguru import logger

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


class ResourceType(Enum):
    """Windows resource types."""
    RT_CURSOR = 1
    RT_BITMAP = 2
    RT_ICON = 3
    RT_MENU = 4
    RT_DIALOG = 5
    RT_STRING = 6
    RT_FONTDIR = 7
    RT_FONT = 8
    RT_ACCELERATOR = 9
    RT_RCDATA = 10
    RT_MESSAGETABLE = 11
    RT_GROUP_CURSOR = 12
    RT_GROUP_ICON = 14
    RT_VERSION = 16
    RT_MANIFEST = 24
    RT_HTML = 23
    UNKNOWN = 0


@dataclass
class ExtractedResource:
    """An extracted resource from a PE file."""
    resource_type: ResourceType
    type_name: str
    resource_id: int
    name: str
    language: int
    offset: int
    size: int
    data: bytes
    hash_md5: str = ""
    hash_sha256: str = ""
    entropy: float = 0.0
    is_pe: bool = False
    is_compressed: bool = False
    detected_type: str = ""  # Detected file type
    
    def __post_init__(self):
        if self.data:
            self.hash_md5 = hashlib.md5(self.data).hexdigest()
            self.hash_sha256 = hashlib.sha256(self.data).hexdigest()
            self.entropy = self._calculate_entropy()
            self.is_pe = self.data[:2] == b'MZ'
            self.detected_type = self._detect_type()
    
    def _calculate_entropy(self) -> float:
        """Calculate Shannon entropy."""
        import math
        if not self.data:
            return 0.0
        
        freq = [0] * 256
        for byte in self.data:
            freq[byte] += 1
        
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = count / len(self.data)
                entropy -= p * math.log2(p)
        
        return entropy
    
    def _detect_type(self) -> str:
        """Detect file type from magic bytes."""
        if len(self.data) < 8:
            return "unknown"
        
        magic = self.data[:8]
        
        # PE file
        if magic[:2] == b'MZ':
            return "pe_executable"
        
        # PNG
        if magic[:8] == b'\x89PNG\r\n\x1a\n':
            return "png_image"
        
        # JPEG
        if magic[:2] == b'\xff\xd8':
            return "jpeg_image"
        
        # GIF
        if magic[:6] in (b'GIF87a', b'GIF89a'):
            return "gif_image"
        
        # ICO
        if magic[:4] == b'\x00\x00\x01\x00':
            return "ico_icon"
        
        # BMP
        if magic[:2] == b'BM':
            return "bmp_image"
        
        # ZIP/JAR/DOCX
        if magic[:4] == b'PK\x03\x04':
            return "zip_archive"
        
        # RAR
        if magic[:7] == b'Rar!\x1a\x07\x00':
            return "rar_archive"
        
        # GZIP
        if magic[:2] == b'\x1f\x8b':
            return "gzip_compressed"
        
        # 7-Zip
        if magic[:6] == b"7z\xbc\xaf'\x1c":
            return "7z_archive"
        
        # PDF
        if magic[:5] == b'%PDF-':
            return "pdf_document"
        
        # XML
        if magic[:5] == b'<?xml':
            return "xml_document"
        
        # Plain text (high ASCII ratio)
        ascii_count = sum(1 for b in self.data[:100] if 32 <= b < 127)
        if ascii_count > 80:
            return "text_data"
        
        return "binary_data"
    
    def to_dict(self) -> dict:
        return {
            "type": self.type_name,
            "resource_id": self.resource_id,
            "name": self.name,
            "language": self.language,
            "offset": f"0x{self.offset:08X}",
            "size": self.size,
            "hash_md5": self.hash_md5,
            "hash_sha256": self.hash_sha256,
            "entropy": round(self.entropy, 2),
            "is_pe": self.is_pe,
            "detected_type": self.detected_type
        }


@dataclass
class VersionInfo:
    """Version information from PE."""
    file_version: str = ""
    product_version: str = ""
    company_name: str = ""
    product_name: str = ""
    file_description: str = ""
    internal_name: str = ""
    original_filename: str = ""
    legal_copyright: str = ""
    legal_trademarks: str = ""
    comments: str = ""
    private_build: str = ""
    special_build: str = ""
    
    def to_dict(self) -> dict:
        return {
            "file_version": self.file_version,
            "product_version": self.product_version,
            "company_name": self.company_name,
            "product_name": self.product_name,
            "file_description": self.file_description,
            "original_filename": self.original_filename,
            "legal_copyright": self.legal_copyright
        }


@dataclass 
class ManifestInfo:
    """Manifest information from PE."""
    raw_xml: str = ""
    requested_privileges: str = ""
    ui_access: bool = False
    dependencies: List[str] = field(default_factory=list)
    trust_info: str = ""
    
    def to_dict(self) -> dict:
        return {
            "requested_privileges": self.requested_privileges,
            "ui_access": self.ui_access,
            "dependencies": self.dependencies
        }


@dataclass
class NestedPE:
    """A PE file found within resources."""
    resource_path: str
    offset: int
    size: int
    data: bytes
    hash_md5: str = ""
    hash_sha256: str = ""
    architecture: str = ""
    subsystem: str = ""
    is_dll: bool = False
    imports_count: int = 0
    exports_count: int = 0
    
    def __post_init__(self):
        if self.data:
            self.hash_md5 = hashlib.md5(self.data).hexdigest()
            self.hash_sha256 = hashlib.sha256(self.data).hexdigest()
            self._analyze()
    
    def _analyze(self):
        """Quick analysis of nested PE."""
        if not HAS_PEFILE or not self.data:
            return
        
        try:
            pe = pefile.PE(data=self.data, fast_load=True)
            
            # Architecture
            if pe.FILE_HEADER.Machine == 0x14c:
                self.architecture = "x86"
            elif pe.FILE_HEADER.Machine == 0x8664:
                self.architecture = "x64"
            
            # DLL?
            self.is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
            
            # Subsystem
            subsystems = {
                1: "Native",
                2: "GUI",
                3: "Console",
            }
            self.subsystem = subsystems.get(pe.OPTIONAL_HEADER.Subsystem, "Unknown")
            
            pe.close()
        except:
            pass
    
    def to_dict(self) -> dict:
        return {
            "resource_path": self.resource_path,
            "offset": f"0x{self.offset:08X}",
            "size": self.size,
            "hash_md5": self.hash_md5,
            "hash_sha256": self.hash_sha256,
            "architecture": self.architecture,
            "is_dll": self.is_dll,
            "subsystem": self.subsystem
        }


@dataclass
class ResourceAnalysisResult:
    """Complete resource analysis result."""
    resources: List[ExtractedResource]
    nested_pes: List[NestedPE]
    version_info: Optional[VersionInfo]
    manifest_info: Optional[ManifestInfo]
    icons: List[bytes]
    statistics: Dict[str, Any]
    suspicious_indicators: List[str]
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    def to_dict(self) -> dict:
        return {
            "total_resources": len(self.resources),
            "nested_pes": len(self.nested_pes),
            "has_version_info": self.version_info is not None,
            "has_manifest": self.manifest_info is not None,
            "icons_count": len(self.icons),
            "statistics": self.statistics,
            "suspicious": self.suspicious_indicators
        }


class ResourceAnalyzer:
    """
    Advanced PE resource analyzer.
    
    Features:
    - Extract all resources with metadata
    - Detect nested PE files (droppers)
    - Parse version information
    - Analyze manifest and privileges
    - Extract icons
    - Detect suspicious patterns
    
    Usage:
        analyzer = ResourceAnalyzer()
        result = analyzer.analyze("sample.exe")
        
        for resource in result.resources:
            print(f"{resource.type_name}: {resource.size} bytes")
        
        for nested in result.nested_pes:
            print(f"Found PE: {nested.hash_md5}")
    """
    
    # Mapping of resource type IDs to names
    RESOURCE_TYPES = {
        1: "RT_CURSOR",
        2: "RT_BITMAP",
        3: "RT_ICON",
        4: "RT_MENU",
        5: "RT_DIALOG",
        6: "RT_STRING",
        7: "RT_FONTDIR",
        8: "RT_FONT",
        9: "RT_ACCELERATOR",
        10: "RT_RCDATA",
        11: "RT_MESSAGETABLE",
        12: "RT_GROUP_CURSOR",
        14: "RT_GROUP_ICON",
        16: "RT_VERSION",
        23: "RT_HTML",
        24: "RT_MANIFEST",
    }
    
    def __init__(self):
        pass
    
    @property
    def available(self) -> bool:
        return HAS_PEFILE
    
    def analyze(self, file_path: str) -> ResourceAnalysisResult:
        """
        Analyze PE file resources.
        
        Args:
            file_path: Path to PE file
            
        Returns:
            ResourceAnalysisResult with all findings
        """
        resources = []
        nested_pes = []
        icons = []
        version_info = None
        manifest_info = None
        suspicious = []
        stats = {
            "total_size": 0,
            "type_counts": {},
            "high_entropy_count": 0
        }
        
        if not HAS_PEFILE:
            return ResourceAnalysisResult(
                resources=[], nested_pes=[], version_info=None,
                manifest_info=None, icons=[], statistics={},
                suspicious=["pefile not installed"]
            )
        
        try:
            pe = pefile.PE(file_path, fast_load=False)
            pe.parse_data_directories(directories=[
                pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_RESOURCE']
            ])
        except Exception as e:
            return ResourceAnalysisResult(
                resources=[], nested_pes=[], version_info=None,
                manifest_info=None, icons=[], statistics={},
                suspicious=[f"Parse error: {e}"]
            )
        
        try:
            if not hasattr(pe, 'DIRECTORY_ENTRY_RESOURCE'):
                return ResourceAnalysisResult(
                    resources=[], nested_pes=[], version_info=None,
                    manifest_info=None, icons=[], statistics={"total_size": 0},
                    suspicious=[]
                )
            
            # Extract all resources
            for entry in pe.DIRECTORY_ENTRY_RESOURCE.entries:
                resource_type = self._get_resource_type(entry)
                type_name = self.RESOURCE_TYPES.get(
                    resource_type.value if isinstance(resource_type, ResourceType) else 0,
                    f"TYPE_{entry.id}" if hasattr(entry, 'id') else "UNKNOWN"
                )
                
                if hasattr(entry, 'directory'):
                    for subentry in entry.directory.entries:
                        if hasattr(subentry, 'directory'):
                            for lang_entry in subentry.directory.entries:
                                resource = self._extract_resource(
                                    pe, entry, subentry, lang_entry,
                                    resource_type, type_name
                                )
                                if resource:
                                    resources.append(resource)
                                    stats["total_size"] += resource.size
                                    
                                    # Count by type
                                    stats["type_counts"][type_name] = \
                                        stats["type_counts"].get(type_name, 0) + 1
                                    
                                    # Check for high entropy
                                    if resource.entropy > 7.5:
                                        stats["high_entropy_count"] += 1
                                        suspicious.append(
                                            f"High entropy resource: {type_name}/{resource.resource_id} "
                                            f"(entropy: {resource.entropy:.2f})"
                                        )
                                    
                                    # Check for nested PE
                                    if resource.is_pe:
                                        nested = NestedPE(
                                            resource_path=f"{type_name}/{resource.name}",
                                            offset=resource.offset,
                                            size=resource.size,
                                            data=resource.data
                                        )
                                        nested_pes.append(nested)
                                        suspicious.append(
                                            f"Nested PE in resources: {type_name}/{resource.name}"
                                        )
                                    
                                    # Collect icons
                                    if resource_type == ResourceType.RT_ICON:
                                        icons.append(resource.data)
            
            # Parse version info
            version_info = self._parse_version_info(pe)
            
            # Parse manifest
            manifest_info = self._parse_manifest(resources)
            
            # Check for suspicious patterns
            if len(nested_pes) > 0:
                suspicious.append(f"Dropper behavior: {len(nested_pes)} embedded PE file(s)")
            
            if stats["high_entropy_count"] > 3:
                suspicious.append("Multiple high-entropy resources - possible encrypted payloads")
            
            # Check for large RCDATA
            for res in resources:
                if res.type_name == "RT_RCDATA" and res.size > 100000:
                    suspicious.append(f"Large RCDATA ({res.size:,} bytes) - possible payload")
            
        except Exception as e:
            logger.error(f"Resource analysis error: {e}")
            suspicious.append(f"Analysis error: {e}")
        
        finally:
            pe.close()
        
        return ResourceAnalysisResult(
            resources=resources,
            nested_pes=nested_pes,
            version_info=version_info,
            manifest_info=manifest_info,
            icons=icons,
            statistics=stats,
            suspicious_indicators=suspicious
        )
    
    def _get_resource_type(self, entry) -> ResourceType:
        """Get resource type from entry."""
        if hasattr(entry, 'id') and entry.id:
            try:
                return ResourceType(entry.id)
            except ValueError:
                return ResourceType.UNKNOWN
        return ResourceType.UNKNOWN
    
    def _extract_resource(self, pe, type_entry, id_entry, lang_entry,
                         resource_type: ResourceType, type_name: str) -> Optional[ExtractedResource]:
        """Extract a single resource."""
        try:
            data_rva = lang_entry.data.struct.OffsetToData
            size = lang_entry.data.struct.Size
            data = pe.get_data(data_rva, size)
            
            # Get resource name
            if hasattr(id_entry, 'name') and id_entry.name:
                name = id_entry.name.__str__()
            else:
                name = str(id_entry.id) if hasattr(id_entry, 'id') else "Unknown"
            
            return ExtractedResource(
                resource_type=resource_type,
                type_name=type_name,
                resource_id=id_entry.id if hasattr(id_entry, 'id') else 0,
                name=name,
                language=lang_entry.id if hasattr(lang_entry, 'id') else 0,
                offset=data_rva,
                size=size,
                data=data
            )
        except Exception as e:
            logger.debug(f"Resource extraction error: {e}")
            return None
    
    def _parse_version_info(self, pe) -> Optional[VersionInfo]:
        """Parse PE version information."""
        try:
            if not hasattr(pe, 'FileInfo') or not pe.FileInfo:
                return None
            
            version = VersionInfo()
            
            for fileinfo in pe.FileInfo:
                for info in fileinfo:
                    if hasattr(info, 'StringTable'):
                        for st in info.StringTable:
                            for entry in st.entries.items():
                                key = entry[0].decode('utf-8', errors='ignore')
                                value = entry[1].decode('utf-8', errors='ignore')
                                
                                if key == 'FileVersion':
                                    version.file_version = value
                                elif key == 'ProductVersion':
                                    version.product_version = value
                                elif key == 'CompanyName':
                                    version.company_name = value
                                elif key == 'ProductName':
                                    version.product_name = value
                                elif key == 'FileDescription':
                                    version.file_description = value
                                elif key == 'InternalName':
                                    version.internal_name = value
                                elif key == 'OriginalFilename':
                                    version.original_filename = value
                                elif key == 'LegalCopyright':
                                    version.legal_copyright = value
            
            return version
            
        except Exception as e:
            logger.debug(f"Version info parse error: {e}")
            return None
    
    def _parse_manifest(self, resources: List[ExtractedResource]) -> Optional[ManifestInfo]:
        """Parse manifest from resources."""
        import re
        
        manifest_resources = [r for r in resources if r.type_name == "RT_MANIFEST"]
        if not manifest_resources:
            return None
        
        manifest_data = manifest_resources[0].data
        try:
            xml = manifest_data.decode('utf-8', errors='ignore')
        except:
            return None
        
        manifest = ManifestInfo(raw_xml=xml)
        
        # Parse requested execution level
        level_match = re.search(r'requestedExecutionLevel.*?level="([^"]+)"', xml)
        if level_match:
            manifest.requested_privileges = level_match.group(1)
        
        # Parse uiAccess
        ui_match = re.search(r'uiAccess="([^"]+)"', xml)
        if ui_match:
            manifest.ui_access = ui_match.group(1).lower() == 'true'
        
        # Parse dependencies
        dep_matches = re.findall(r'assemblyIdentity.*?name="([^"]+)"', xml)
        manifest.dependencies = dep_matches
        
        return manifest
    
    def extract_resource(self, file_path: str, resource_type: str, 
                        resource_id: int) -> Optional[bytes]:
        """Extract a specific resource."""
        result = self.analyze(file_path)
        
        for res in result.resources:
            if res.type_name == resource_type and res.resource_id == resource_id:
                return res.data
        
        return None
    
    def save_resources(self, file_path: str, output_dir: str) -> List[str]:
        """Save all resources to files."""
        import os
        
        result = self.analyze(file_path)
        saved = []
        
        os.makedirs(output_dir, exist_ok=True)
        
        for res in result.resources:
            # Determine extension
            ext_map = {
                "pe_executable": ".exe",
                "png_image": ".png",
                "jpeg_image": ".jpg",
                "gif_image": ".gif",
                "ico_icon": ".ico",
                "bmp_image": ".bmp",
                "zip_archive": ".zip",
                "xml_document": ".xml",
                "text_data": ".txt",
            }
            ext = ext_map.get(res.detected_type, ".bin")
            
            filename = f"{res.type_name}_{res.resource_id}{ext}"
            filepath = os.path.join(output_dir, filename)
            
            with open(filepath, 'wb') as f:
                f.write(res.data)
            
            saved.append(filepath)
        
        return saved


def analyze_resources(file_path: str) -> ResourceAnalysisResult:
    """Convenience function to analyze resources."""
    return ResourceAnalyzer().analyze(file_path)


