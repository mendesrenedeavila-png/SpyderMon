"""
Shellcode Emulator - Emulate x86/x64 shellcode using Unicorn Engine
Provides step-by-step execution, API hooks, and payload extraction
"""

from typing import Dict, List, Optional, Callable, Any, Tuple
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import struct
from loguru import logger

try:
    from unicorn import (
        Uc, UC_ARCH_X86, UC_MODE_32, UC_MODE_64,
        UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE,
        UC_HOOK_MEM_FETCH, UC_HOOK_INTR,
        UC_ERR_OK, UcError
    )
    from unicorn.x86_const import (
        UC_X86_REG_EAX, UC_X86_REG_EBX, UC_X86_REG_ECX, UC_X86_REG_EDX,
        UC_X86_REG_ESI, UC_X86_REG_EDI, UC_X86_REG_EBP, UC_X86_REG_ESP,
        UC_X86_REG_EIP,
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
        UC_X86_REG_RIP, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_R10,
        UC_X86_REG_R11, UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14,
        UC_X86_REG_R15, UC_X86_REG_EFLAGS
    )
    HAS_UNICORN = True
except ImportError:
    HAS_UNICORN = False


class EmulatorMode(Enum):
    """Emulator execution mode."""
    X86 = "x86"
    X64 = "x64"


class EmulatorState(Enum):
    """Emulator state."""
    READY = "ready"
    RUNNING = "running"
    PAUSED = "paused"
    STOPPED = "stopped"
    ERROR = "error"


@dataclass
class TraceEntry:
    """A single trace entry."""
    address: int
    instruction: str
    registers: Dict[str, int]
    memory_access: Optional[Tuple[str, int, int]] = None  # (type, addr, value)
    api_call: Optional[str] = None
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    def to_dict(self) -> dict:
        return {
            "address": f"0x{self.address:08X}",
            "instruction": self.instruction,
            "api_call": self.api_call,
            "memory_access": self.memory_access
        }


@dataclass
class ExtractedPayload:
    """A payload extracted during emulation."""
    address: int
    data: bytes
    payload_type: str  # "shellcode", "decoded_string", "url", etc.
    description: str = ""
    
    def to_dict(self) -> dict:
        return {
            "address": f"0x{self.address:08X}",
            "size": len(self.data),
            "type": self.payload_type,
            "description": self.description,
            "data_hex": self.data[:100].hex()
        }


@dataclass
class EmulationResult:
    """Result of shellcode emulation."""
    success: bool
    instructions_executed: int
    trace: List[TraceEntry]
    extracted_payloads: List[ExtractedPayload]
    api_calls: List[str]
    memory_writes: List[Tuple[int, bytes]]
    final_registers: Dict[str, int]
    error_message: str = ""
    execution_time_ms: float = 0.0
    
    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "instructions_executed": self.instructions_executed,
            "api_calls": self.api_calls,
            "payloads_extracted": len(self.extracted_payloads),
            "error": self.error_message
        }


# Fake API addresses for hooking
FAKE_API_BASE = 0x70000000
FAKE_APIS = {
    0x70001000: "kernel32!LoadLibraryA",
    0x70001100: "kernel32!LoadLibraryW",
    0x70002000: "kernel32!GetProcAddress",
    0x70003000: "kernel32!VirtualAlloc",
    0x70003100: "kernel32!VirtualAllocEx",
    0x70004000: "kernel32!VirtualProtect",
    0x70005000: "kernel32!CreateThread",
    0x70006000: "kernel32!WriteProcessMemory",
    0x70007000: "kernel32!ExitProcess",
    0x70008000: "kernel32!GetModuleHandleA",
    0x70009000: "ws2_32!WSAStartup",
    0x7000A000: "ws2_32!socket",
    0x7000B000: "ws2_32!connect",
    0x7000C000: "ws2_32!send",
    0x7000D000: "ws2_32!recv",
    0x7000E000: "wininet!InternetOpenA",
    0x7000F000: "wininet!InternetOpenUrlA",
}


class ShellcodeEmulator:
    """
    Emulate shellcode using Unicorn Engine.
    
    Features:
    - x86/x64 emulation
    - Step-by-step execution
    - API call hooking and logging
    - Memory access tracking
    - Payload extraction
    
    Usage:
        emu = ShellcodeEmulator()
        emu.load_shellcode(shellcode_bytes)
        result = emu.run()
        
        for api in result.api_calls:
            print(f"API called: {api}")
        
        for payload in result.extracted_payloads:
            print(f"Extracted: {payload.payload_type}")
    """
    
    def __init__(self, mode: EmulatorMode = EmulatorMode.X64):
        self._mode = mode
        self._uc: Optional['Uc'] = None
        self._state = EmulatorState.READY
        
        # Memory layout
        self._code_base = 0x10000
        self._code_size = 0x10000
        self._stack_base = 0x80000
        self._stack_size = 0x10000
        self._heap_base = 0x100000
        self._heap_size = 0x100000
        
        # Tracking
        self._trace: List[TraceEntry] = []
        self._api_calls: List[str] = []
        self._memory_writes: List[Tuple[int, bytes]] = []
        self._extracted: List[ExtractedPayload] = []
        self._instruction_count = 0
        self._max_instructions = 100000
        
        # Hooks
        self._api_hooks: Dict[int, Callable] = {}
        
        # Capstone for disassembly (optional)
        self._cs = None
        self._init_capstone()
    
    @property
    def available(self) -> bool:
        """Check if Unicorn is available."""
        return HAS_UNICORN
    
    def _init_capstone(self):
        """Initialize Capstone for instruction disassembly."""
        try:
            from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
            mode = CS_MODE_64 if self._mode == EmulatorMode.X64 else CS_MODE_32
            self._cs = Cs(CS_ARCH_X86, mode)
        except ImportError:
            self._cs = None
    
    def _init_unicorn(self):
        """Initialize Unicorn engine."""
        if not HAS_UNICORN:
            raise RuntimeError("Unicorn not installed. Run: pip install unicorn")
        
        mode = UC_MODE_64 if self._mode == EmulatorMode.X64 else UC_MODE_32
        self._uc = Uc(UC_ARCH_X86, mode)
        
        # Map memory regions
        self._uc.mem_map(self._code_base, self._code_size)
        self._uc.mem_map(self._stack_base, self._stack_size)
        self._uc.mem_map(self._heap_base, self._heap_size)
        self._uc.mem_map(FAKE_API_BASE, 0x100000)  # Fake API region
        
        # Initialize stack pointer
        sp = self._stack_base + self._stack_size - 0x1000
        if self._mode == EmulatorMode.X64:
            self._uc.reg_write(UC_X86_REG_RSP, sp)
            self._uc.reg_write(UC_X86_REG_RBP, sp)
        else:
            self._uc.reg_write(UC_X86_REG_ESP, sp)
            self._uc.reg_write(UC_X86_REG_EBP, sp)
        
        # Set up hooks
        self._uc.hook_add(UC_HOOK_CODE, self._hook_code)
        self._uc.hook_add(UC_HOOK_MEM_WRITE, self._hook_mem_write)
    
    def set_mode(self, mode: EmulatorMode):
        """Set emulation mode."""
        self._mode = mode
        self._init_capstone()
    
    def load_shellcode(self, shellcode: bytes, base_address: int = None):
        """Load shellcode into emulator memory."""
        if base_address:
            self._code_base = base_address
        
        self._init_unicorn()
        self._uc.mem_write(self._code_base, shellcode)
        self._state = EmulatorState.READY
        
        logger.info(f"Loaded {len(shellcode)} bytes at 0x{self._code_base:08X}")
    
    def set_register(self, reg_name: str, value: int):
        """Set a register value."""
        if not self._uc:
            raise RuntimeError("Emulator not initialized")
        
        reg_map = self._get_reg_map()
        if reg_name.upper() in reg_map:
            self._uc.reg_write(reg_map[reg_name.upper()], value)
    
    def get_register(self, reg_name: str) -> int:
        """Get a register value."""
        if not self._uc:
            return 0
        
        reg_map = self._get_reg_map()
        if reg_name.upper() in reg_map:
            return self._uc.reg_read(reg_map[reg_name.upper()])
        return 0
    
    def get_all_registers(self) -> Dict[str, int]:
        """Get all register values."""
        if not self._uc:
            return {}
        
        regs = {}
        reg_map = self._get_reg_map()
        for name, reg_id in reg_map.items():
            regs[name] = self._uc.reg_read(reg_id)
        return regs
    
    def _get_reg_map(self) -> Dict[str, int]:
        """Get register name to ID mapping."""
        if self._mode == EmulatorMode.X64:
            return {
                "RAX": UC_X86_REG_RAX, "RBX": UC_X86_REG_RBX,
                "RCX": UC_X86_REG_RCX, "RDX": UC_X86_REG_RDX,
                "RSI": UC_X86_REG_RSI, "RDI": UC_X86_REG_RDI,
                "RBP": UC_X86_REG_RBP, "RSP": UC_X86_REG_RSP,
                "RIP": UC_X86_REG_RIP,
                "R8": UC_X86_REG_R8, "R9": UC_X86_REG_R9,
                "R10": UC_X86_REG_R10, "R11": UC_X86_REG_R11,
                "R12": UC_X86_REG_R12, "R13": UC_X86_REG_R13,
                "R14": UC_X86_REG_R14, "R15": UC_X86_REG_R15,
                "EFLAGS": UC_X86_REG_EFLAGS
            }
        else:
            return {
                "EAX": UC_X86_REG_EAX, "EBX": UC_X86_REG_EBX,
                "ECX": UC_X86_REG_ECX, "EDX": UC_X86_REG_EDX,
                "ESI": UC_X86_REG_ESI, "EDI": UC_X86_REG_EDI,
                "EBP": UC_X86_REG_EBP, "ESP": UC_X86_REG_ESP,
                "EIP": UC_X86_REG_EIP,
                "EFLAGS": UC_X86_REG_EFLAGS
            }
    
    def run(self, max_instructions: int = None, timeout_ms: int = 30000) -> EmulationResult:
        """
        Run the shellcode.
        
        Args:
            max_instructions: Maximum instructions to execute
            timeout_ms: Timeout in milliseconds
            
        Returns:
            EmulationResult with execution details
        """
        if not self._uc:
            return EmulationResult(
                success=False,
                instructions_executed=0,
                trace=[],
                extracted_payloads=[],
                api_calls=[],
                memory_writes=[],
                final_registers={},
                error_message="Emulator not initialized"
            )
        
        if max_instructions:
            self._max_instructions = max_instructions
        
        # Reset tracking
        self._trace.clear()
        self._api_calls.clear()
        self._memory_writes.clear()
        self._extracted.clear()
        self._instruction_count = 0
        
        self._state = EmulatorState.RUNNING
        error_msg = ""
        
        import time
        start_time = time.time()
        
        try:
            end_address = self._code_base + self._code_size
            self._uc.emu_start(
                self._code_base,
                end_address,
                timeout=timeout_ms * 1000,  # Convert to microseconds
                count=self._max_instructions
            )
            self._state = EmulatorState.STOPPED
            
        except UcError as e:
            error_msg = str(e)
            self._state = EmulatorState.ERROR
            logger.debug(f"Emulation error: {e}")
        
        except Exception as e:
            error_msg = str(e)
            self._state = EmulatorState.ERROR
            logger.error(f"Emulation exception: {e}")
        
        elapsed_ms = (time.time() - start_time) * 1000
        
        return EmulationResult(
            success=self._state != EmulatorState.ERROR,
            instructions_executed=self._instruction_count,
            trace=self._trace.copy(),
            extracted_payloads=self._extracted.copy(),
            api_calls=self._api_calls.copy(),
            memory_writes=self._memory_writes.copy(),
            final_registers=self.get_all_registers(),
            error_message=error_msg,
            execution_time_ms=elapsed_ms
        )
    
    def step(self) -> Optional[TraceEntry]:
        """Execute one instruction."""
        if not self._uc:
            return None
        
        try:
            # Get current IP
            ip_reg = UC_X86_REG_RIP if self._mode == EmulatorMode.X64 else UC_X86_REG_EIP
            ip = self._uc.reg_read(ip_reg)
            
            self._uc.emu_start(ip, ip + 20, count=1)
            
            if self._trace:
                return self._trace[-1]
            return None
            
        except Exception as e:
            logger.debug(f"Step error: {e}")
            return None
    
    def read_memory(self, address: int, size: int) -> bytes:
        """Read memory."""
        if not self._uc:
            return b''
        try:
            return self._uc.mem_read(address, size)
        except:
            return b''
    
    def write_memory(self, address: int, data: bytes):
        """Write memory."""
        if self._uc:
            self._uc.mem_write(address, data)
    
    def _hook_code(self, uc, address, size, user_data):
        """Code execution hook."""
        self._instruction_count += 1
        
        # Stop if limit reached
        if self._instruction_count >= self._max_instructions:
            uc.emu_stop()
            return
        
        # Disassemble instruction
        insn_str = f"0x{address:08X}"
        if self._cs:
            try:
                code = uc.mem_read(address, size)
                for insn in self._cs.disasm(code, address):
                    insn_str = f"{insn.mnemonic} {insn.op_str}"
                    break
            except:
                pass
        
        # Check for API call
        api_call = None
        if address in FAKE_APIS:
            api_call = FAKE_APIS[address]
            self._api_calls.append(api_call)
            self._handle_api_call(address, api_call)
        
        # Record trace
        entry = TraceEntry(
            address=address,
            instruction=insn_str,
            registers=self.get_all_registers(),
            api_call=api_call
        )
        self._trace.append(entry)
    
    def _hook_mem_write(self, uc, access, address, size, value, user_data):
        """Memory write hook."""
        try:
            data = uc.mem_read(address, size)
            self._memory_writes.append((address, data))
            
            # Check for interesting patterns
            self._check_extracted_payload(address, data)
        except:
            pass
    
    def _handle_api_call(self, address: int, api_name: str):
        """Handle fake API calls."""
        if not self._uc:
            return
        
        # Simple implementations for common APIs
        if "VirtualAlloc" in api_name:
            # Return address in heap
            if self._mode == EmulatorMode.X64:
                self._uc.reg_write(UC_X86_REG_RAX, self._heap_base)
            else:
                self._uc.reg_write(UC_X86_REG_EAX, self._heap_base)
        
        elif "LoadLibrary" in api_name:
            # Return fake module handle
            if self._mode == EmulatorMode.X64:
                self._uc.reg_write(UC_X86_REG_RAX, 0x76000000)
            else:
                self._uc.reg_write(UC_X86_REG_EAX, 0x76000000)
        
        elif "GetProcAddress" in api_name:
            # Return fake function address
            if self._mode == EmulatorMode.X64:
                self._uc.reg_write(UC_X86_REG_RAX, 0x76001000)
            else:
                self._uc.reg_write(UC_X86_REG_EAX, 0x76001000)
    
    def _check_extracted_payload(self, address: int, data: bytes):
        """Check if written data is an extractable payload."""
        if len(data) < 16:
            return
        
        # Check for PE header
        if data[:2] == b'MZ':
            self._extracted.append(ExtractedPayload(
                address=address,
                data=data,
                payload_type="pe_file",
                description="Dropped PE file"
            ))
            return
        
        # Check for shellcode patterns
        if data[:4] in (b'\xfc\xe8', b'\xe8\x00\x00\x00', b'\x60\xe8'):
            self._extracted.append(ExtractedPayload(
                address=address,
                data=data,
                payload_type="shellcode",
                description="Decoded shellcode"
            ))
            return
        
        # Check for readable strings
        try:
            text = data.decode('utf-8', errors='strict')
            if len(text) > 20 and all(32 <= ord(c) < 127 for c in text):
                self._extracted.append(ExtractedPayload(
                    address=address,
                    data=data,
                    payload_type="decoded_string",
                    description=f"Decoded string: {text[:50]}"
                ))
        except:
            pass
    
    def add_api_hook(self, address: int, handler: Callable):
        """Add custom API hook."""
        self._api_hooks[address] = handler
    
    def get_trace(self) -> List[TraceEntry]:
        """Get execution trace."""
        return self._trace.copy()
    
    def get_extracted_payloads(self) -> List[ExtractedPayload]:
        """Get extracted payloads."""
        return self._extracted.copy()
    
    def reset(self):
        """Reset emulator state."""
        self._uc = None
        self._trace.clear()
        self._api_calls.clear()
        self._memory_writes.clear()
        self._extracted.clear()
        self._instruction_count = 0
        self._state = EmulatorState.READY


def emulate_shellcode(shellcode: bytes, mode: str = 'x64', 
                      max_instructions: int = 10000) -> EmulationResult:
    """
    Convenience function to emulate shellcode.
    
    Args:
        shellcode: Raw shellcode bytes
        mode: 'x86' or 'x64'
        max_instructions: Maximum instructions to execute
        
    Returns:
        EmulationResult
    """
    emu_mode = EmulatorMode.X64 if mode == 'x64' else EmulatorMode.X86
    emu = ShellcodeEmulator(mode=emu_mode)
    emu.load_shellcode(shellcode)
    return emu.run(max_instructions=max_instructions)


