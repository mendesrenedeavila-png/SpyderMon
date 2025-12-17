"""
Memory Dumper - Dump process memory for offline analysis
Extracts strings and data from running processes
"""

import os
import ctypes
from ctypes import wintypes
from typing import List, Dict, Optional, Tuple
from dataclasses import dataclass
from datetime import datetime
from loguru import logger

# Windows constants
PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_VM_READ = 0x0010
MEM_COMMIT = 0x1000
PAGE_READABLE = 0x02 | 0x04 | 0x20 | 0x40  # PAGE_READONLY, PAGE_READWRITE, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE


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
class MemoryRegion:
    """Information about a memory region."""
    base_address: int
    size: int
    protection: int
    state: int
    readable: bool


@dataclass
class DumpResult:
    """Result of memory dump operation."""
    pid: int
    process_name: str
    timestamp: str
    output_path: str
    total_size: int
    regions_dumped: int
    strings_found: int


class MemoryDumper:
    """
    Dump process memory for offline analysis.
    
    Usage:
        dumper = MemoryDumper()
        result = dumper.dump_process(pid, output_dir)
        strings = dumper.extract_strings(result.output_path)
    """
    
    def __init__(self):
        self._kernel32 = ctypes.windll.kernel32
    
    def get_process_regions(self, pid: int) -> List[MemoryRegion]:
        """
        Get list of memory regions for a process.
        
        Args:
            pid: Process ID
        
        Returns:
            List of MemoryRegion objects
        """
        regions = []
        
        try:
            handle = self._kernel32.OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                False,
                pid
            )
            
            if not handle:
                logger.warning(f"Could not open process {pid}")
                return regions
            
            try:
                address = 0
                mbi = MEMORY_BASIC_INFORMATION()
                
                while self._kernel32.VirtualQueryEx(
                    handle,
                    ctypes.c_void_p(address),
                    ctypes.byref(mbi),
                    ctypes.sizeof(mbi)
                ):
                    if mbi.State == MEM_COMMIT:
                        readable = bool(mbi.Protect & PAGE_READABLE)
                        regions.append(MemoryRegion(
                            base_address=mbi.BaseAddress,
                            size=mbi.RegionSize,
                            protection=mbi.Protect,
                            state=mbi.State,
                            readable=readable
                        ))
                    
                    address = mbi.BaseAddress + mbi.RegionSize
                    if address >= 0x7FFFFFFF0000:  # Max user-mode address
                        break
                        
            finally:
                self._kernel32.CloseHandle(handle)
                
        except Exception as e:
            logger.error(f"Error getting memory regions: {e}")
        
        return regions
    
    def dump_process(
        self,
        pid: int,
        output_dir: str,
        process_name: str = "unknown"
    ) -> Optional[DumpResult]:
        """
        Dump process memory to file.
        
        Args:
            pid: Process ID
            output_dir: Directory to save dump
            process_name: Name of process (for filename)
        
        Returns:
            DumpResult or None on failure
        """
        try:
            os.makedirs(output_dir, exist_ok=True)
            
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            safe_name = "".join(c if c.isalnum() else "_" for c in process_name)
            output_path = os.path.join(output_dir, f"{safe_name}_{pid}_{timestamp}.dmp")
            
            handle = self._kernel32.OpenProcess(
                PROCESS_QUERY_INFORMATION | PROCESS_VM_READ,
                False,
                pid
            )
            
            if not handle:
                logger.error(f"Could not open process {pid}")
                return None
            
            try:
                regions = self.get_process_regions(pid)
                total_size = 0
                regions_dumped = 0
                
                with open(output_path, 'wb') as f:
                    for region in regions:
                        if region.readable and region.size < 100 * 1024 * 1024:  # Limit 100MB per region
                            buffer = ctypes.create_string_buffer(region.size)
                            bytes_read = ctypes.c_size_t(0)
                            
                            success = self._kernel32.ReadProcessMemory(
                                handle,
                                ctypes.c_void_p(region.base_address),
                                buffer,
                                region.size,
                                ctypes.byref(bytes_read)
                            )
                            
                            if success and bytes_read.value > 0:
                                # Write header for this region
                                header = f"\n=== REGION 0x{region.base_address:016X} SIZE {region.size} ===\n".encode()
                                f.write(header)
                                f.write(buffer.raw[:bytes_read.value])
                                total_size += bytes_read.value
                                regions_dumped += 1
                
                # Count strings
                strings = self.extract_strings(output_path)
                
                logger.info(f"Dumped {regions_dumped} regions, {total_size} bytes")
                
                return DumpResult(
                    pid=pid,
                    process_name=process_name,
                    timestamp=timestamp,
                    output_path=output_path,
                    total_size=total_size,
                    regions_dumped=regions_dumped,
                    strings_found=len(strings)
                )
                
            finally:
                self._kernel32.CloseHandle(handle)
                
        except Exception as e:
            logger.error(f"Error dumping process: {e}")
            return None
    
    def extract_strings(
        self,
        dump_path: str,
        min_length: int = 4,
        max_results: int = 10000
    ) -> List[str]:
        """
        Extract printable strings from memory dump.
        
        Args:
            dump_path: Path to dump file
            min_length: Minimum string length
            max_results: Maximum number of strings to return
        
        Returns:
            List of extracted strings
        """
        strings = []
        
        try:
            with open(dump_path, 'rb') as f:
                data = f.read()
            
            # ASCII strings
            current = []
            for byte in data:
                if 32 <= byte <= 126:  # Printable ASCII
                    current.append(chr(byte))
                else:
                    if len(current) >= min_length:
                        strings.append(''.join(current))
                        if len(strings) >= max_results:
                            break
                    current = []
            
            if current and len(current) >= min_length and len(strings) < max_results:
                strings.append(''.join(current))
            
            # Remove duplicates
            strings = list(dict.fromkeys(strings))
            
        except Exception as e:
            logger.error(f"Error extracting strings: {e}")
        
        return strings[:max_results]
    
    def find_patterns(
        self,
        dump_path: str,
        patterns: List[bytes]
    ) -> Dict[bytes, List[int]]:
        """
        Find byte patterns in memory dump.
        
        Args:
            dump_path: Path to dump file
            patterns: List of byte patterns to search
        
        Returns:
            Dict mapping patterns to list of offsets
        """
        results = {p: [] for p in patterns}
        
        try:
            with open(dump_path, 'rb') as f:
                data = f.read()
            
            for pattern in patterns:
                offset = 0
                while True:
                    pos = data.find(pattern, offset)
                    if pos == -1:
                        break
                    results[pattern].append(pos)
                    offset = pos + 1
                    
        except Exception as e:
            logger.error(f"Error finding patterns: {e}")
        
        return results
    
    @staticmethod
    def get_dump_dir() -> str:
        """Get default dump directory."""
        path = os.path.join(os.path.expanduser("~"), ".cage", "dumps")
        os.makedirs(path, exist_ok=True)
        return path


