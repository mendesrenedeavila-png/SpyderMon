"""
Patch Diffing - Compare two PE files to identify code changes
Used for vulnerability research and update analysis
"""

from typing import Dict, List, Optional, Set, Tuple, Any
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import hashlib
import json
from loguru import logger

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


class DiffType(Enum):
    """Types of differences."""
    ADDED = "added"
    REMOVED = "removed"
    MODIFIED = "modified"
    UNCHANGED = "unchanged"


@dataclass
class FunctionDiff:
    """Difference in a function between two binaries."""
    name: str
    address_old: int
    address_new: int
    diff_type: DiffType
    size_old: int = 0
    size_new: int = 0
    hash_old: str = ""
    hash_new: str = ""
    similarity: float = 0.0
    changed_bytes: int = 0
    
    @property
    def size_delta(self) -> int:
        return self.size_new - self.size_old
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.diff_type.value,
            "address_old": f"0x{self.address_old:08X}" if self.address_old else None,
            "address_new": f"0x{self.address_new:08X}" if self.address_new else None,
            "size_delta": self.size_delta,
            "similarity": f"{self.similarity:.1%}",
            "changed_bytes": self.changed_bytes
        }


@dataclass
class SectionDiff:
    """Difference in a section between two binaries."""
    name: str
    diff_type: DiffType
    va_old: int = 0
    va_new: int = 0
    size_old: int = 0
    size_new: int = 0
    entropy_old: float = 0.0
    entropy_new: float = 0.0
    hash_old: str = ""
    hash_new: str = ""
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "type": self.diff_type.value,
            "size_old": self.size_old,
            "size_new": self.size_new,
            "size_delta": self.size_new - self.size_old,
            "entropy_old": round(self.entropy_old, 2),
            "entropy_new": round(self.entropy_new, 2)
        }


@dataclass
class ImportDiff:
    """Difference in imports between two binaries."""
    dll_name: str
    function_name: str
    diff_type: DiffType
    ordinal: int = 0
    
    def to_dict(self) -> dict:
        return {
            "dll": self.dll_name,
            "function": self.function_name,
            "type": self.diff_type.value
        }


@dataclass
class StringDiff:
    """Difference in strings between two binaries."""
    string: str
    diff_type: DiffType
    address_old: int = 0
    address_new: int = 0
    
    def to_dict(self) -> dict:
        return {
            "string": self.string[:100],
            "type": self.diff_type.value
        }


@dataclass
class PatchDiffResult:
    """Complete diff result between two PE files."""
    file_old: str
    file_new: str
    function_diffs: List[FunctionDiff]
    section_diffs: List[SectionDiff]
    import_diffs: List[ImportDiff]
    string_diffs: List[StringDiff]
    header_changes: Dict[str, Any]
    statistics: Dict[str, Any]
    security_implications: List[str]
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def total_changes(self) -> int:
        return (len(self.function_diffs) + len(self.section_diffs) + 
                len(self.import_diffs) + len(self.string_diffs))
    
    @property
    def functions_added(self) -> int:
        return sum(1 for f in self.function_diffs if f.diff_type == DiffType.ADDED)
    
    @property
    def functions_removed(self) -> int:
        return sum(1 for f in self.function_diffs if f.diff_type == DiffType.REMOVED)
    
    @property
    def functions_modified(self) -> int:
        return sum(1 for f in self.function_diffs if f.diff_type == DiffType.MODIFIED)
    
    def to_dict(self) -> dict:
        return {
            "file_old": self.file_old,
            "file_new": self.file_new,
            "statistics": self.statistics,
            "functions": {
                "added": self.functions_added,
                "removed": self.functions_removed,
                "modified": self.functions_modified
            },
            "section_diffs": [s.to_dict() for s in self.section_diffs],
            "import_diffs": [i.to_dict() for i in self.import_diffs],
            "security_implications": self.security_implications
        }
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


class PatchDiffer:
    """
    Compare two PE files to identify changes.
    
    Features:
    - Section comparison
    - Function-level diffing
    - Import/Export changes
    - String additions/removals
    - Security implication analysis
    
    Usage:
        differ = PatchDiffer()
        result = differ.diff("old.exe", "new.exe")
        
        print(f"Functions modified: {result.functions_modified}")
        for func in diffresult.function_diffs:
            if func.diff_type == DiffType.MODIFIED:
                print(f"  {func.name}: {func.similarity:.1%} similar")
    """
    
    def __init__(self):
        pass
    
    @property
    def available(self) -> bool:
        return HAS_PEFILE
    
    def diff(self, file_old: str, file_new: str) -> PatchDiffResult:
        """
        Compare two PE files.
        
        Args:
            file_old: Path to the old/original PE file
            file_new: Path to the new/patched PE file
            
        Returns:
            PatchDiffResult with all differences
        """
        if not HAS_PEFILE:
            return PatchDiffResult(
                file_old=file_old, file_new=file_new,
                function_diffs=[], section_diffs=[], import_diffs=[],
                string_diffs=[], header_changes={}, statistics={},
                security_implications=["pefile not installed"]
            )
        
        function_diffs = []
        section_diffs = []
        import_diffs = []
        string_diffs = []
        header_changes = {}
        security_implications = []
        
        try:
            pe_old = pefile.PE(file_old, fast_load=False)
            pe_new = pefile.PE(file_new, fast_load=False)
        except Exception as e:
            return PatchDiffResult(
                file_old=file_old, file_new=file_new,
                function_diffs=[], section_diffs=[], import_diffs=[],
                string_diffs=[], header_changes={}, statistics={},
                security_implications=[f"Parse error: {e}"]
            )
        
        try:
            # Compare headers
            header_changes = self._compare_headers(pe_old, pe_new)
            
            # Compare sections
            section_diffs = self._compare_sections(pe_old, pe_new)
            
            # Compare imports
            import_diffs = self._compare_imports(pe_old, pe_new)
            
            # Compare strings
            string_diffs = self._compare_strings(pe_old, pe_new)
            
            # Find function-level changes
            function_diffs = self._compare_functions(pe_old, pe_new)
            
            # Analyze security implications
            security_implications = self._analyze_security(
                header_changes, section_diffs, import_diffs
            )
            
            # Calculate statistics
            statistics = {
                "size_old": len(open(file_old, 'rb').read()),
                "size_new": len(open(file_new, 'rb').read()),
                "sections_old": len(pe_old.sections),
                "sections_new": len(pe_new.sections),
                "imports_added": sum(1 for i in import_diffs if i.diff_type == DiffType.ADDED),
                "imports_removed": sum(1 for i in import_diffs if i.diff_type == DiffType.REMOVED),
                "strings_added": sum(1 for s in string_diffs if s.diff_type == DiffType.ADDED),
                "strings_removed": sum(1 for s in string_diffs if s.diff_type == DiffType.REMOVED),
            }
            
        except Exception as e:
            logger.error(f"Diff error: {e}")
            security_implications.append(f"Analysis error: {e}")
            statistics = {}
        
        finally:
            pe_old.close()
            pe_new.close()
        
        return PatchDiffResult(
            file_old=file_old,
            file_new=file_new,
            function_diffs=function_diffs,
            section_diffs=section_diffs,
            import_diffs=import_diffs,
            string_diffs=string_diffs,
            header_changes=header_changes,
            statistics=statistics,
            security_implications=security_implications
        )
    
    def _compare_headers(self, pe_old, pe_new) -> Dict[str, Any]:
        """Compare PE headers."""
        changes = {}
        
        # File header changes
        if pe_old.FILE_HEADER.TimeDateStamp != pe_new.FILE_HEADER.TimeDateStamp:
            changes['timestamp'] = {
                'old': pe_old.FILE_HEADER.TimeDateStamp,
                'new': pe_new.FILE_HEADER.TimeDateStamp
            }
        
        if pe_old.FILE_HEADER.Machine != pe_new.FILE_HEADER.Machine:
            changes['machine'] = {
                'old': pe_old.FILE_HEADER.Machine,
                'new': pe_new.FILE_HEADER.Machine
            }
        
        # Optional header changes
        opt_old = pe_old.OPTIONAL_HEADER
        opt_new = pe_new.OPTIONAL_HEADER
        
        if opt_old.AddressOfEntryPoint != opt_new.AddressOfEntryPoint:
            changes['entry_point'] = {
                'old': f"0x{opt_old.AddressOfEntryPoint:08X}",
                'new': f"0x{opt_new.AddressOfEntryPoint:08X}"
            }
        
        if opt_old.ImageBase != opt_new.ImageBase:
            changes['image_base'] = {
                'old': f"0x{opt_old.ImageBase:08X}",
                'new': f"0x{opt_new.ImageBase:08X}"
            }
        
        if opt_old.SizeOfImage != opt_new.SizeOfImage:
            changes['size_of_image'] = {
                'old': opt_old.SizeOfImage,
                'new': opt_new.SizeOfImage
            }
        
        # DLL characteristics
        if opt_old.DllCharacteristics != opt_new.DllCharacteristics:
            changes['dll_characteristics'] = {
                'old': opt_old.DllCharacteristics,
                'new': opt_new.DllCharacteristics
            }
        
        return changes
    
    def _compare_sections(self, pe_old, pe_new) -> List[SectionDiff]:
        """Compare PE sections."""
        diffs = []
        
        sections_old = {s.Name.rstrip(b'\x00').decode('utf-8', errors='ignore'): s 
                       for s in pe_old.sections}
        sections_new = {s.Name.rstrip(b'\x00').decode('utf-8', errors='ignore'): s 
                       for s in pe_new.sections}
        
        all_sections = set(sections_old.keys()) | set(sections_new.keys())
        
        for name in all_sections:
            if name in sections_old and name in sections_new:
                sec_old = sections_old[name]
                sec_new = sections_new[name]
                
                # Get section data
                data_old = pe_old.get_data(sec_old.VirtualAddress, sec_old.SizeOfRawData)
                data_new = pe_new.get_data(sec_new.VirtualAddress, sec_new.SizeOfRawData)
                
                hash_old = hashlib.md5(data_old).hexdigest()
                hash_new = hashlib.md5(data_new).hexdigest()
                
                if hash_old != hash_new:
                    diffs.append(SectionDiff(
                        name=name,
                        diff_type=DiffType.MODIFIED,
                        va_old=sec_old.VirtualAddress,
                        va_new=sec_new.VirtualAddress,
                        size_old=sec_old.SizeOfRawData,
                        size_new=sec_new.SizeOfRawData,
                        entropy_old=self._calculate_entropy(data_old),
                        entropy_new=self._calculate_entropy(data_new),
                        hash_old=hash_old,
                        hash_new=hash_new
                    ))
            
            elif name in sections_old:
                sec_old = sections_old[name]
                diffs.append(SectionDiff(
                    name=name,
                    diff_type=DiffType.REMOVED,
                    va_old=sec_old.VirtualAddress,
                    size_old=sec_old.SizeOfRawData
                ))
            
            else:
                sec_new = sections_new[name]
                diffs.append(SectionDiff(
                    name=name,
                    diff_type=DiffType.ADDED,
                    va_new=sec_new.VirtualAddress,
                    size_new=sec_new.SizeOfRawData
                ))
        
        return diffs
    
    def _compare_imports(self, pe_old, pe_new) -> List[ImportDiff]:
        """Compare imports."""
        diffs = []
        
        imports_old = set()
        imports_new = set()
        
        if hasattr(pe_old, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe_old.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode('utf-8', errors='ignore')
                for imp in entry.imports:
                    name = imp.name.decode('utf-8', errors='ignore') if imp.name else f"ord_{imp.ordinal}"
                    imports_old.add((dll, name))
        
        if hasattr(pe_new, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in pe_new.DIRECTORY_ENTRY_IMPORT:
                dll = entry.dll.decode('utf-8', errors='ignore')
                for imp in entry.imports:
                    name = imp.name.decode('utf-8', errors='ignore') if imp.name else f"ord_{imp.ordinal}"
                    imports_new.add((dll, name))
        
        # Added imports
        for dll, func in (imports_new - imports_old):
            diffs.append(ImportDiff(
                dll_name=dll,
                function_name=func,
                diff_type=DiffType.ADDED
            ))
        
        # Removed imports
        for dll, func in (imports_old - imports_new):
            diffs.append(ImportDiff(
                dll_name=dll,
                function_name=func,
                diff_type=DiffType.REMOVED
            ))
        
        return diffs
    
    def _compare_strings(self, pe_old, pe_new, min_length: int = 8) -> List[StringDiff]:
        """Compare strings in the binaries."""
        import re
        
        diffs = []
        
        # Extract strings from both files
        data_old = pe_old.__data__
        data_new = pe_new.__data__
        
        pattern = rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}'
        
        strings_old = set()
        for match in re.finditer(pattern, data_old):
            try:
                strings_old.add(match.group().decode('ascii'))
            except:
                pass
        
        strings_new = set()
        for match in re.finditer(pattern, data_new):
            try:
                strings_new.add(match.group().decode('ascii'))
            except:
                pass
        
        # Added strings (limit to 100)
        for s in list(strings_new - strings_old)[:100]:
            diffs.append(StringDiff(
                string=s,
                diff_type=DiffType.ADDED
            ))
        
        # Removed strings (limit to 100)
        for s in list(strings_old - strings_new)[:100]:
            diffs.append(StringDiff(
                string=s,
                diff_type=DiffType.REMOVED
            ))
        
        return diffs
    
    def _compare_functions(self, pe_old, pe_new) -> List[FunctionDiff]:
        """Compare functions between binaries."""
        # This is a simplified version - full implementation would use disassembly
        diffs = []
        
        # Compare exports as a proxy for function comparison
        exports_old = {}
        exports_new = {}
        
        if hasattr(pe_old, 'DIRECTORY_ENTRY_EXPORT'):
            for exp in pe_old.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    name = exp.name.decode('utf-8', errors='ignore')
                    exports_old[name] = exp.address
        
        if hasattr(pe_new, 'DIRECTORY_ENTRY_EXPORT'):
            for exp in pe_new.DIRECTORY_ENTRY_EXPORT.symbols:
                if exp.name:
                    name = exp.name.decode('utf-8', errors='ignore')
                    exports_new[name] = exp.address
        
        all_exports = set(exports_old.keys()) | set(exports_new.keys())
        
        for name in all_exports:
            if name in exports_old and name in exports_new:
                addr_old = exports_old[name]
                addr_new = exports_new[name]
                
                # Check if function code changed
                try:
                    code_old = pe_old.get_data(addr_old, 64)
                    code_new = pe_new.get_data(addr_new, 64)
                    
                    if code_old != code_new:
                        # Calculate similarity
                        matching = sum(1 for a, b in zip(code_old, code_new) if a == b)
                        similarity = matching / max(len(code_old), len(code_new), 1)
                        
                        diffs.append(FunctionDiff(
                            name=name,
                            address_old=addr_old,
                            address_new=addr_new,
                            diff_type=DiffType.MODIFIED,
                            similarity=similarity,
                            changed_bytes=len(code_old) - matching
                        ))
                except:
                    pass
            
            elif name in exports_old:
                diffs.append(FunctionDiff(
                    name=name,
                    address_old=exports_old[name],
                    address_new=0,
                    diff_type=DiffType.REMOVED
                ))
            
            else:
                diffs.append(FunctionDiff(
                    name=name,
                    address_old=0,
                    address_new=exports_new[name],
                    diff_type=DiffType.ADDED
                ))
        
        return diffs
    
    def _analyze_security(self, header_changes: Dict, section_diffs: List[SectionDiff],
                         import_diffs: List[ImportDiff]) -> List[str]:
        """Analyze security implications of changes."""
        implications = []
        
        # Check for ASLR/DEP changes
        if 'dll_characteristics' in header_changes:
            old_chars = header_changes['dll_characteristics']['old']
            new_chars = header_changes['dll_characteristics']['new']
            
            ASLR_FLAG = 0x0040
            DEP_FLAG = 0x0100
            
            if (old_chars & ASLR_FLAG) and not (new_chars & ASLR_FLAG):
                implications.append("⚠️ ASLR DISABLED - Security downgrade")
            elif not (old_chars & ASLR_FLAG) and (new_chars & ASLR_FLAG):
                implications.append("✅ ASLR ENABLED - Security improvement")
            
            if (old_chars & DEP_FLAG) and not (new_chars & DEP_FLAG):
                implications.append("⚠️ DEP DISABLED - Security downgrade")
            elif not (old_chars & DEP_FLAG) and (new_chars & DEP_FLAG):
                implications.append("✅ DEP ENABLED - Security improvement")
        
        # Check for suspicious new imports
        suspicious_apis = [
            'VirtualAlloc', 'VirtualProtect', 'CreateRemoteThread',
            'WriteProcessMemory', 'SetWindowsHookEx', 'GetAsyncKeyState'
        ]
        
        for imp in import_diffs:
            if imp.diff_type == DiffType.ADDED:
                if any(api in imp.function_name for api in suspicious_apis):
                    implications.append(f"⚠️ New suspicious API: {imp.dll_name}!{imp.function_name}")
        
        # Check for section changes
        for sec in section_diffs:
            if sec.diff_type == DiffType.ADDED and sec.name not in ['.text', '.data', '.rdata', '.rsrc']:
                implications.append(f"⚠️ New section added: {sec.name}")
            
            if sec.diff_type == DiffType.MODIFIED:
                if sec.name == '.text':
                    implications.append(f"📝 Code section modified (.text)")
        
        # Entry point changes
        if 'entry_point' in header_changes:
            implications.append(f"📍 Entry point changed: {header_changes['entry_point']['old']} → {header_changes['entry_point']['new']}")
        
        return implications
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy."""
        import math
        if not data:
            return 0.0
        
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = count / len(data)
                entropy -= p * math.log2(p)
        
        return entropy


def compare_files(file_old: str, file_new: str) -> PatchDiffResult:
    """Convenience function to compare files."""
    return PatchDiffer().diff(file_old, file_new)


