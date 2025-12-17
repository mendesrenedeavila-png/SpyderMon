"""
Windows-specific utilities for Cage
Provides Job Object functionality for resource limiting.
"""

import ctypes
from ctypes import wintypes
from typing import Optional

# Windows API constants
JOB_OBJECT_LIMIT_PROCESS_MEMORY = 0x00000100
JOB_OBJECT_LIMIT_JOB_MEMORY = 0x00000200
JOB_OBJECT_LIMIT_WORKINGSET = 0x00000001
JOB_OBJECT_CPU_RATE_CONTROL_ENABLE = 0x00000001
JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP = 0x00000004

# Job Object info classes
JobObjectBasicLimitInformation = 2
JobObjectExtendedLimitInformation = 9
JobObjectCpuRateControlInformation = 15


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_ulonglong),
        ("WriteOperationCount", ctypes.c_ulonglong),
        ("OtherOperationCount", ctypes.c_ulonglong),
        ("ReadTransferCount", ctypes.c_ulonglong),
        ("WriteTransferCount", ctypes.c_ulonglong),
        ("OtherTransferCount", ctypes.c_ulonglong),
    ]


class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.POINTER(ctypes.c_ulong)),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class JOBOBJECT_CPU_RATE_CONTROL_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("ControlFlags", wintypes.DWORD),
        ("CpuRate", wintypes.DWORD),
    ]


# Windows API functions
kernel32 = ctypes.windll.kernel32

CreateJobObjectW = kernel32.CreateJobObjectW
CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
CreateJobObjectW.restype = wintypes.HANDLE

OpenProcess = kernel32.OpenProcess
OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
OpenProcess.restype = wintypes.HANDLE

AssignProcessToJobObject = kernel32.AssignProcessToJobObject
AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
AssignProcessToJobObject.restype = wintypes.BOOL

SetInformationJobObject = kernel32.SetInformationJobObject
SetInformationJobObject.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD]
SetInformationJobObject.restype = wintypes.BOOL

CloseHandle = kernel32.CloseHandle
CloseHandle.argtypes = [wintypes.HANDLE]
CloseHandle.restype = wintypes.BOOL

# Process access rights
PROCESS_ALL_ACCESS = 0x1F0FFF
PROCESS_SET_QUOTA = 0x0100
PROCESS_TERMINATE = 0x0001


class JobObject:
    """
    Windows Job Object wrapper for resource limiting.
    """
    
    def __init__(self, name: Optional[str] = None):
        """Create a new Job Object."""
        self._handle = CreateJobObjectW(None, name)
        if not self._handle:
            raise OSError(f"Failed to create Job Object: {ctypes.get_last_error()}")
        
        self._process_handles = []
    
    def assign_process(self, pid: int) -> bool:
        """Assign a process to this Job Object."""
        process_handle = OpenProcess(PROCESS_ALL_ACCESS, False, pid)
        if not process_handle:
            raise OSError(f"Failed to open process {pid}: {ctypes.get_last_error()}")
        
        result = AssignProcessToJobObject(self._handle, process_handle)
        if result:
            self._process_handles.append(process_handle)
        else:
            CloseHandle(process_handle)
            raise OSError(f"Failed to assign process to Job Object: {ctypes.get_last_error()}")
        
        return True
    
    def set_memory_limit(self, limit_mb: int):
        """Set memory limit in megabytes."""
        limit_bytes = limit_mb * 1024 * 1024
        
        info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_PROCESS_MEMORY
        info.ProcessMemoryLimit = limit_bytes
        
        result = SetInformationJobObject(
            self._handle,
            JobObjectExtendedLimitInformation,
            ctypes.byref(info),
            ctypes.sizeof(info)
        )
        
        if not result:
            raise OSError(f"Failed to set memory limit: {ctypes.get_last_error()}")
    
    def set_cpu_limit(self, limit_percent: int):
        """Set CPU limit as percentage (1-100)."""
        # CPU rate is specified in 100ths of a percent (1-10000)
        cpu_rate = limit_percent * 100
        
        info = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION()
        info.ControlFlags = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP
        info.CpuRate = cpu_rate
        
        result = SetInformationJobObject(
            self._handle,
            JobObjectCpuRateControlInformation,
            ctypes.byref(info),
            ctypes.sizeof(info)
        )
        
        if not result:
            # CPU rate control might not be available on older Windows versions
            error = ctypes.get_last_error()
            if error != 0:
                # Just log warning, don't fail
                pass
    
    def close(self):
        """Close the Job Object and all associated handles."""
        for handle in self._process_handles:
            CloseHandle(handle)
        self._process_handles.clear()
        
        if self._handle:
            CloseHandle(self._handle)
            self._handle = None
    
    def __del__(self):
        """Destructor to ensure handles are closed."""
        self.close()


# Global job object registry
_job_objects = {}


def apply_job_limits(pid: int, cpu_limit: int = 0, memory_limit_mb: int = 0) -> bool:
    """
    Apply resource limits to a process using Windows Job Objects.
    
    Args:
        pid: Process ID
        cpu_limit: CPU limit percentage (0 = no limit)
        memory_limit_mb: Memory limit in MB (0 = no limit)
    
    Returns:
        True if limits were applied successfully
    """
    global _job_objects
    
    # Remove any existing job object for this PID
    if pid in _job_objects:
        _job_objects[pid].close()
        del _job_objects[pid]
    
    if cpu_limit == 0 and memory_limit_mb == 0:
        return True
    
    try:
        job = JobObject(f"CageJob_{pid}")
        job.assign_process(pid)
        
        if memory_limit_mb > 0:
            job.set_memory_limit(memory_limit_mb)
        
        if cpu_limit > 0:
            job.set_cpu_limit(cpu_limit)
        
        _job_objects[pid] = job
        return True
        
    except Exception as e:
        print(f"Warning: Could not apply job limits: {e}")
        return False


def remove_job_limits(pid: int):
    """Remove job limits from a process."""
    global _job_objects
    
    if pid in _job_objects:
        _job_objects[pid].close()
        del _job_objects[pid]


