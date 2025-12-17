"""
Memory reader - Extracts readable strings from process memory
Uses Windows API to read process memory
Improved version with better error handling
"""

import ctypes
from ctypes import wintypes
from typing import List, Set, Optional
from dataclasses import dataclass
from datetime import datetime
import re
import psutil
from loguru import logger

# Windows API constants
PROCESS_VM_READ = 0x0010
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_ALL_ACCESS = 0x1F0FFF
MEM_COMMIT = 0x1000
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80

# Readable protection flags
READABLE_PROTECTIONS = (
    PAGE_READONLY, PAGE_READWRITE, PAGE_WRITECOPY,
    PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY
)

# String extraction settings
MIN_STRING_LENGTH = 4
MAX_STRING_LENGTH = 500

# Windows API
kernel32 = ctypes.windll.kernel32


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BaseAddress", ctypes.c_void_p),
        ("AllocationBase", ctypes.c_void_p),
        ("AllocationProtect", wintypes.DWORD),
        ("RegionSize", ctypes.c_size_t),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
    ]


@dataclass
class MemoryString:
    """A string found in process memory."""
    content: str
    address: int
    category: str
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    def to_dict(self):
        return {
            "content": self.content,
            "address": hex(self.address),
            "category": self.category,
            "timestamp": self.timestamp.isoformat()
        }


# Patterns for categorizing strings
PATTERNS = {
    "url": re.compile(r'^https?://[^\s<>"{}|\\^`\[\]]+$'),
    "email": re.compile(r'^[\w.+-]+@[\w-]+\.[\w.-]+$'),
    "ip_address": re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'),
    "path": re.compile(r'^[A-Za-z]:\\[^<>:"|?*]+$'),
    "sql": re.compile(r'^(SELECT|INSERT|UPDATE|DELETE|CREATE|DROP|ALTER)\s', re.IGNORECASE),
    "json": re.compile(r'^\s*[\[{].*[\]}]\s*$'),
    "registry": re.compile(r'^(HKEY_|HKLM|HKCU|HKU|HKCR)'),
}


class MemoryReader:
    """Read and extract strings from process memory."""
    
    def __init__(self):
        self._found_strings: Set[str] = set()
        self._string_history: List[MemoryString] = []
        self._category_stats = {}
    
    def read_process_strings(self, pid: int, max_strings: int = 1000) -> List[MemoryString]:
        """Read strings from process memory using psutil + Windows API."""
        strings = []
        
        logger.info(f"Tentando ler memória do processo PID {pid}")
        
        # First try using psutil to get memory maps
        try:
            proc = psutil.Process(pid)
            
            # Try to get memory maps
            try:
                memory_maps = proc.memory_maps()
                logger.info(f"Found {len(memory_maps)} mapas de memória")
                
                # Extract paths from memory maps
                for mmap in memory_maps:
                    path = mmap.path
                    if path and len(path) >= MIN_STRING_LENGTH:
                        if path not in self._found_strings:
                            self._found_strings.add(path)
                            ms = MemoryString(
                                content=path,
                                address=0,
                                category=self._categorize(path)
                            )
                            strings.append(ms)
                            self._string_history.append(ms)
                            
            except (psutil.AccessDenied, psutil.NoSuchProcess) as e:
                logger.warning(f"Não foi possível acessar mapas de memória: {e}")
                
        except Exception as e:
            logger.error(f"Erro ao acessar processo: {e}")
        
        # Now try to read actual memory using Windows API
        try:
            strings.extend(self._read_memory_api(pid, max_strings - len(strings)))
        except Exception as e:
            logger.error(f"Erro ao ler memória via API: {e}")
        
        # If still no strings, extract from command line and environment
        try:
            proc = psutil.Process(pid)
            
            # Command line
            try:
                cmdline = proc.cmdline()
                for arg in cmdline:
                    if len(arg) >= MIN_STRING_LENGTH and arg not in self._found_strings:
                        self._found_strings.add(arg)
                        ms = MemoryString(
                            content=arg,
                            address=0,
                            category=self._categorize(arg)
                        )
                        strings.append(ms)
                        self._string_history.append(ms)
            except:
                pass
            
            # Environment variables
            try:
                environ = proc.environ()
                for key, value in environ.items():
                    for s in [f"{key}={value}", value]:
                        if len(s) >= MIN_STRING_LENGTH and s not in self._found_strings:
                            self._found_strings.add(s)
                            ms = MemoryString(
                                content=s[:MAX_STRING_LENGTH],
                                address=0,
                                category=self._categorize(s)
                            )
                            strings.append(ms)
                            self._string_history.append(ms)
            except:
                pass
            
            # Open files paths
            try:
                for f in proc.open_files():
                    if f.path not in self._found_strings:
                        self._found_strings.add(f.path)
                        ms = MemoryString(
                            content=f.path,
                            address=0,
                            category="path"
                        )
                        strings.append(ms)
                        self._string_history.append(ms)
            except:
                pass
            
            # Network connections
            try:
                for conn in proc.net_connections():
                    if conn.raddr:
                        addr_str = f"{conn.raddr.ip}:{conn.raddr.port}"
                        if addr_str not in self._found_strings:
                            self._found_strings.add(addr_str)
                            ms = MemoryString(
                                content=addr_str,
                                address=0,
                                category="ip_address"
                            )
                            strings.append(ms)
                            self._string_history.append(ms)
            except:
                pass
                
        except Exception as e:
            logger.error(f"Erro ao extrair dados do processo: {e}")
        
        logger.info(f"Total de strings extraídas: {len(strings)}")
        return strings
    
    def _read_memory_api(self, pid: int, max_strings: int) -> List[MemoryString]:
        """Read memory using Windows API with better error handling."""
        strings = []
        
        # Try different access levels
        for access in [PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, PROCESS_ALL_ACCESS]:
            handle = kernel32.OpenProcess(access, False, pid)
            
            if handle:
                logger.info(f"Processo aberto com handle {handle}")
                break
        else:
            error = ctypes.get_last_error()
            logger.warning(f"Não foi possível abrir processo. Erro: {error}")
            return strings
        
        try:
            address = 0x10000  # Start after reserved area
            mbi = MEMORY_BASIC_INFORMATION()
            mbi_size = ctypes.sizeof(mbi)
            regions_scanned = 0
            
            while len(strings) < max_strings and regions_scanned < 1000:
                result = kernel32.VirtualQueryEx(
                    handle,
                    ctypes.c_void_p(address),
                    ctypes.byref(mbi),
                    mbi_size
                )
                
                if not result:
                    break
                
                regions_scanned += 1
                
                # Get base address and region size, handle None
                base_addr = mbi.BaseAddress or address
                region_sz = mbi.RegionSize or 0x1000
                
                # Check if committed and readable
                if mbi.State == MEM_COMMIT and mbi.Protect in READABLE_PROTECTIONS:
                    read_size = min(region_sz, 512 * 1024)  # Max 512KB per region
                    
                    try:
                        extracted = self._extract_strings_from_region(
                            handle, base_addr, read_size
                        )
                        
                        for s in extracted:
                            if len(strings) >= max_strings:
                                break
                            if s.content not in self._found_strings:
                                self._found_strings.add(s.content)
                                strings.append(s)
                                self._string_history.append(s)
                    except:
                        pass
                
                # Next region
                if region_sz == 0:
                    address += 0x1000
                else:
                    address = base_addr + region_sz
                
                # Safety bounds (32-bit user space)
                if address >= 0x7FFF0000:
                    break
                    
        finally:
            kernel32.CloseHandle(handle)
        
        logger.info(f"Regiões escaneadas: {regions_scanned}, strings: {len(strings)}")
        return strings
    
    def _extract_strings_from_region(self, handle, base_address: int, 
                                     size: int) -> List[MemoryString]:
        """Extract strings from a memory region."""
        strings = []
        
        buffer = ctypes.create_string_buffer(size)
        bytes_read = ctypes.c_size_t()
        
        success = kernel32.ReadProcessMemory(
            handle,
            ctypes.c_void_p(base_address),
            buffer,
            size,
            ctypes.byref(bytes_read)
        )
        
        if not success or bytes_read.value == 0:
            return strings
        
        data = buffer.raw[:bytes_read.value]
        
        # Extract ASCII strings
        strings.extend(self._extract_ascii(data, base_address))
        
        # Extract Unicode strings
        strings.extend(self._extract_unicode(data, base_address))
        
        return strings
    
    def _extract_ascii(self, data: bytes, base_address: int) -> List[MemoryString]:
        """Extract ASCII strings from data."""
        strings = []
        current = []
        start_offset = 0
        
        for i, byte in enumerate(data):
            if 32 <= byte <= 126:
                if not current:
                    start_offset = i
                current.append(chr(byte))
            else:
                if len(current) >= MIN_STRING_LENGTH:
                    content = ''.join(current)[:MAX_STRING_LENGTH]
                    if self._is_interesting(content):
                        strings.append(MemoryString(
                            content=content,
                            address=base_address + start_offset,
                            category=self._categorize(content)
                        ))
                current = []
        
        return strings
    
    def _extract_unicode(self, data: bytes, base_address: int) -> List[MemoryString]:
        """Extract Unicode (UTF-16LE) strings from data."""
        strings = []
        
        try:
            i = 0
            while i < len(data) - 1:
                if data[i+1] == 0 and 32 <= data[i] <= 126:
                    start = i
                    chars = []
                    
                    while i < len(data) - 1:
                        if data[i+1] == 0 and 32 <= data[i] <= 126:
                            chars.append(chr(data[i]))
                            i += 2
                        else:
                            break
                    
                    if len(chars) >= MIN_STRING_LENGTH:
                        content = ''.join(chars)[:MAX_STRING_LENGTH]
                        if self._is_interesting(content):
                            strings.append(MemoryString(
                                content=content,
                                address=base_address + start,
                                category=self._categorize(content)
                            ))
                else:
                    i += 1
        except:
            pass
        
        return strings
    
    def _is_interesting(self, s: str) -> bool:
        """Check if a string is interesting."""
        if len(s) < MIN_STRING_LENGTH:
            return False
        
        letters = sum(1 for c in s if c.isalpha())
        if letters < 2:
            return False
        
        unique = len(set(s))
        if unique < 3:
            return False
        
        return True
    
    def _categorize(self, s: str) -> str:
        """Categorize a string based on its content."""
        for category, pattern in PATTERNS.items():
            if pattern.match(s):
                return category
        
        if '\\' in s and ':' in s:
            return "path"
        if s.startswith('http'):
            return "url"
        if '@' in s and '.' in s:
            return "email"
        
        return "text"
    
    def get_urls(self) -> List[str]:
        return [s.content for s in self._string_history if s.category == "url"]
    
    def get_paths(self) -> List[str]:
        return [s.content for s in self._string_history if s.category == "path"]
    
    def get_sql(self) -> List[str]:
        return [s.content for s in self._string_history if s.category == "sql"]
    
    def get_by_category(self, category: str) -> List[MemoryString]:
        return [s for s in self._string_history if s.category == category]
    
    def get_stats(self) -> dict:
        stats = {}
        for s in self._string_history:
            stats[s.category] = stats.get(s.category, 0) + 1
        return {
            "total": len(self._string_history),
            "unique": len(self._found_strings),
            "by_category": stats
        }
    
    def clear(self):
        self._found_strings.clear()
        self._string_history.clear()
        self._category_stats.clear()


