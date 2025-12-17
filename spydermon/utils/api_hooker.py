"""
API Hooker - Real-time Windows API interception using Frida
Captures all system calls made by a process for detailed analysis
"""

import threading
import json
from typing import Dict, List, Optional, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from loguru import logger

try:
    import frida
    HAS_FRIDA = True
except ImportError:
    HAS_FRIDA = False


class APICategory(Enum):
    """Categories of Windows APIs for classification."""
    FILE = "File Operations"
    REGISTRY = "Registry"
    PROCESS = "Process/Thread"
    NETWORK = "Network"
    MEMORY = "Memory"
    CRYPTO = "Cryptography"
    DEBUG = "Anti-Debug"
    OTHER = "Other"


@dataclass
class APICall:
    """Represents a captured API call."""
    timestamp: datetime
    function: str
    module: str
    category: APICategory
    arguments: List[str] = field(default_factory=list)
    return_value: Optional[str] = None
    thread_id: int = 0
    stack_trace: List[str] = field(default_factory=list)
    
    @property
    def is_suspicious(self) -> bool:
        """Check if this API call is suspicious."""
        suspicious_apis = {
            'VirtualAllocEx', 'WriteProcessMemory', 'CreateRemoteThread',
            'NtUnmapViewOfSection', 'SetWindowsHookEx', 'GetAsyncKeyState',
            'IsDebuggerPresent', 'CheckRemoteDebuggerPresent',
            'CreateToolhelp32Snapshot', 'OpenProcess'
        }
        return self.function in suspicious_apis


# JavaScript injection script for Frida
FRIDA_SCRIPT = '''
'use strict';

// API hooks configuration
const hooks = {
    // File Operations
    'kernel32.dll': {
        'CreateFileW': {
            args: ['lpFileName', 'dwDesiredAccess', 'dwShareMode', 'lpSecurityAttributes', 'dwCreationDisposition', 'dwFlagsAndAttributes', 'hTemplateFile'],
            category: 'FILE'
        },
        'ReadFile': {
            args: ['hFile', 'lpBuffer', 'nNumberOfBytesToRead', 'lpNumberOfBytesRead', 'lpOverlapped'],
            category: 'FILE'
        },
        'WriteFile': {
            args: ['hFile', 'lpBuffer', 'nNumberOfBytesToWrite', 'lpNumberOfBytesWritten', 'lpOverlapped'],
            category: 'FILE'
        },
        'DeleteFileW': {
            args: ['lpFileName'],
            category: 'FILE'
        },
        
        // Process Operations
        'CreateProcessW': {
            args: ['lpApplicationName', 'lpCommandLine', 'lpProcessAttributes', 'lpThreadAttributes', 'bInheritHandles', 'dwCreationFlags', 'lpEnvironment', 'lpCurrentDirectory', 'lpStartupInfo', 'lpProcessInformation'],
            category: 'PROCESS'
        },
        'OpenProcess': {
            args: ['dwDesiredAccess', 'bInheritHandle', 'dwProcessId'],
            category: 'PROCESS'
        },
        'VirtualAllocEx': {
            args: ['hProcess', 'lpAddress', 'dwSize', 'flAllocationType', 'flProtect'],
            category: 'MEMORY'
        },
        'WriteProcessMemory': {
            args: ['hProcess', 'lpBaseAddress', 'lpBuffer', 'nSize', 'lpNumberOfBytesWritten'],
            category: 'MEMORY'
        },
        'CreateRemoteThread': {
            args: ['hProcess', 'lpThreadAttributes', 'dwStackSize', 'lpStartAddress', 'lpParameter', 'dwCreationFlags', 'lpThreadId'],
            category: 'PROCESS'
        },
        
        // Library Loading
        'LoadLibraryW': {
            args: ['lpLibFileName'],
            category: 'PROCESS'
        },
        'GetProcAddress': {
            args: ['hModule', 'lpProcName'],
            category: 'PROCESS'
        }
    },
    
    // Registry Operations
    'advapi32.dll': {
        'RegOpenKeyExW': {
            args: ['hKey', 'lpSubKey', 'ulOptions', 'samDesired', 'phkResult'],
            category: 'REGISTRY'
        },
        'RegSetValueExW': {
            args: ['hKey', 'lpValueName', 'Reserved', 'dwType', 'lpData', 'cbData'],
            category: 'REGISTRY'
        },
        'RegQueryValueExW': {
            args: ['hKey', 'lpValueName', 'lpReserved', 'lpType', 'lpData', 'lpcbData'],
            category: 'REGISTRY'
        },
        'RegCreateKeyExW': {
            args: ['hKey', 'lpSubKey', 'Reserved', 'lpClass', 'dwOptions', 'samDesired', 'lpSecurityAttributes', 'phkResult', 'lpdwDisposition'],
            category: 'REGISTRY'
        },
        
        // Crypto
        'CryptEncrypt': {
            args: ['hKey', 'hHash', 'Final', 'dwFlags', 'pbData', 'pdwDataLen', 'dwBufLen'],
            category: 'CRYPTO'
        },
        'CryptDecrypt': {
            args: ['hKey', 'hHash', 'Final', 'dwFlags', 'pbData', 'pdwDataLen'],
            category: 'CRYPTO'
        }
    },
    
    // Network Operations
    'ws2_32.dll': {
        'connect': {
            args: ['s', 'name', 'namelen'],
            category: 'NETWORK'
        },
        'send': {
            args: ['s', 'buf', 'len', 'flags'],
            category: 'NETWORK'
        },
        'recv': {
            args: ['s', 'buf', 'len', 'flags'],
            category: 'NETWORK'
        },
        'WSAConnect': {
            args: ['s', 'name', 'namelen', 'lpCallerData', 'lpCalleeData', 'lpSQOS', 'lpGQOS'],
            category: 'NETWORK'
        }
    },
    
    // WinHTTP
    'winhttp.dll': {
        'WinHttpOpen': {
            args: ['pszAgentW', 'dwAccessType', 'pszProxyW', 'pszProxyBypassW', 'dwFlags'],
            category: 'NETWORK'
        },
        'WinHttpConnect': {
            args: ['hSession', 'pswzServerName', 'nServerPort', 'dwReserved'],
            category: 'NETWORK'
        },
        'WinHttpSendRequest': {
            args: ['hRequest', 'lpszHeaders', 'dwHeadersLength', 'lpOptional', 'dwOptionalLength', 'dwTotalLength', 'dwContext'],
            category: 'NETWORK'
        }
    },
    
    // Anti-Debug Detection
    'ntdll.dll': {
        'NtQueryInformationProcess': {
            args: ['ProcessHandle', 'ProcessInformationClass', 'ProcessInformation', 'ProcessInformationLength', 'ReturnLength'],
            category: 'DEBUG'
        }
    }
};

// Helper to read wide string
function readWideString(ptr) {
    if (ptr.isNull()) return "NULL";
    try {
        return ptr.readUtf16String() || "NULL";
    } catch (e) {
        return ptr.toString();
    }
}

// Helper to read ANSI string
function readAnsiString(ptr) {
    if (ptr.isNull()) return "NULL";
    try {
        return ptr.readCString() || "NULL";
    } catch (e) {
        return ptr.toString();
    }
}

// Install hooks
for (const [moduleName, functions] of Object.entries(hooks)) {
    const mod = Process.getModuleByName(moduleName);
    if (!mod) continue;
    
    for (const [funcName, config] of Object.entries(functions)) {
        const funcAddr = mod.getExportByName(funcName);
        if (!funcAddr) continue;
        
        Interceptor.attach(funcAddr, {
            onEnter: function(args) {
                const callArgs = [];
                for (let i = 0; i < config.args.length && i < 7; i++) {
                    const argName = config.args[i];
                    if (argName.toLowerCase().includes('filename') || 
                        argName.toLowerCase().includes('libfile') ||
                        argName.toLowerCase().includes('subkey') ||
                        argName.toLowerCase().includes('valuename') ||
                        argName.toLowerCase().includes('commandline') ||
                        argName.toLowerCase().includes('servername')) {
                        callArgs.push(argName + '=' + readWideString(args[i]));
                    } else if (argName.toLowerCase().includes('procname')) {
                        callArgs.push(argName + '=' + readAnsiString(args[i]));
                    } else {
                        callArgs.push(argName + '=' + args[i]);
                    }
                }
                
                this.call = {
                    timestamp: Date.now(),
                    function: funcName,
                    module: moduleName,
                    category: config.category,
                    arguments: callArgs,
                    threadId: Process.getCurrentThreadId()
                };
            },
            onLeave: function(retval) {
                this.call.returnValue = retval.toString();
                send(this.call);
            }
        });
    }
}

send({type: 'ready', message: 'Hooks installed successfully'});
'''


class APIHooker:
    """
    Real-time API hooking using Frida framework.
    
    Intercepts Windows API calls to monitor process behavior in detail.
    Requires Frida to be installed: pip install frida frida-tools
    
    Usage:
        hooker = APIHooker()
        hooker.add_callback(lambda call: print(call.function))
        hooker.attach(pid)
        # ... wait for events ...
        hooker.detach()
    """
    
    def __init__(self):
        self._session: Optional[object] = None
        self._script: Optional[object] = None
        self._calls: List[APICall] = []
        self._callbacks: List[Callable[[APICall], None]] = []
        self._lock = threading.Lock()
        self._attached = False
    
    @property
    def available(self) -> bool:
        """Check if Frida is available."""
        return HAS_FRIDA
    
    @property
    def is_attached(self) -> bool:
        """Check if currently attached to a process."""
        return self._attached
    
    def add_callback(self, callback: Callable[[APICall], None]):
        """Add callback for API call events."""
        self._callbacks.append(callback)
    
    def attach(self, pid: int) -> bool:
        """Attach to a process by PID."""
        if not HAS_FRIDA:
            logger.warning("Frida not installed. Run: pip install frida frida-tools")
            return False
        
        try:
            self._session = frida.attach(pid)
            self._script = self._session.create_script(FRIDA_SCRIPT)
            self._script.on('message', self._on_message)
            self._script.load()
            self._attached = True
            logger.info(f"API Hooker attached to PID {pid}")
            return True
            
        except Exception as e:
            logger.error(f"Failed to attach: {e}")
            return False
    
    def detach(self):
        """Detach from the process."""
        try:
            if self._script:
                self._script.unload()
            if self._session:
                self._session.detach()
        except:
            pass
        finally:
            self._session = None
            self._script = None
            self._attached = False
            logger.info("API Hooker detached")
    
    def _on_message(self, message: dict, data):
        """Handle messages from Frida script."""
        if message['type'] == 'send':
            payload = message['payload']
            
            if payload.get('type') == 'ready':
                logger.info(payload.get('message', 'Hooks ready'))
                return
            
            try:
                call = APICall(
                    timestamp=datetime.fromtimestamp(payload['timestamp'] / 1000),
                    function=payload['function'],
                    module=payload['module'],
                    category=APICategory[payload['category']],
                    arguments=payload.get('arguments', []),
                    return_value=payload.get('returnValue'),
                    thread_id=payload.get('threadId', 0)
                )
                
                with self._lock:
                    self._calls.append(call)
                
                for callback in self._callbacks:
                    try:
                        callback(call)
                    except Exception as e:
                        logger.debug(f"Callback error: {e}")
                        
            except Exception as e:
                logger.debug(f"Parse error: {e}")
    
    def get_calls(self, category: Optional[APICategory] = None) -> List[APICall]:
        """Get captured API calls, optionally filtered by category."""
        with self._lock:
            if category:
                return [c for c in self._calls if c.category == category]
            return list(self._calls)
    
    def get_suspicious_calls(self) -> List[APICall]:
        """Get only suspicious API calls."""
        with self._lock:
            return [c for c in self._calls if c.is_suspicious]
    
    def get_statistics(self) -> Dict[str, int]:
        """Get call statistics by category."""
        stats = {}
        with self._lock:
            for call in self._calls:
                cat = call.category.value
                stats[cat] = stats.get(cat, 0) + 1
        return stats
    
    def clear(self):
        """Clear captured calls."""
        with self._lock:
            self._calls.clear()


