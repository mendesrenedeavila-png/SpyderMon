"""
Disassembler - x86/x64 disassembly using Capstone engine
Provides code analysis and pattern detection capabilities
"""

from typing import Dict, List, Optional, Set, Tuple, Generator
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import struct
from loguru import logger

try:
    from capstone import (
        Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64,
        CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET, CS_GRP_INT,
        CS_OP_IMM, CS_OP_MEM, CS_OP_REG
    )
    from capstone.x86 import X86_REG_RIP, X86_REG_EIP
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


class InstructionType(Enum):
    """Classification of instruction types."""
    NORMAL = "normal"
    CALL = "call"
    JUMP = "jump"
    CONDITIONAL_JUMP = "cond_jump"
    RET = "ret"
    INT = "interrupt"
    NOP = "nop"
    PUSH = "push"
    POP = "pop"
    MOV = "mov"
    CMP = "cmp"
    TEST = "test"
    LEA = "lea"
    SYSCALL = "syscall"
    SUSPICIOUS = "suspicious"


@dataclass
class Instruction:
    """Disassembled instruction."""
    address: int
    size: int
    mnemonic: str
    op_str: str
    bytes_hex: str
    instruction_type: InstructionType
    is_control_flow: bool = False
    target_address: Optional[int] = None
    references: List[int] = field(default_factory=list)
    comment: str = ""
    
    def __str__(self) -> str:
        return f"{self.address:08X}: {self.bytes_hex:<20} {self.mnemonic:<8} {self.op_str}"
    
    @property
    def is_call(self) -> bool:
        return self.instruction_type == InstructionType.CALL
    
    @property
    def is_jump(self) -> bool:
        return self.instruction_type in (InstructionType.JUMP, InstructionType.CONDITIONAL_JUMP)
    
    @property
    def is_ret(self) -> bool:
        return self.instruction_type == InstructionType.RET


@dataclass
class Function:
    """Identified function."""
    start_address: int
    end_address: int
    name: str
    instructions: List[Instruction] = field(default_factory=list)
    calls_to: List[int] = field(default_factory=list)
    called_from: List[int] = field(default_factory=list)
    
    @property
    def size(self) -> int:
        return self.end_address - self.start_address


@dataclass
class XRef:
    """Cross-reference."""
    from_addr: int
    to_addr: int
    xref_type: str  # "call", "jump", "data"


@dataclass
class DisassemblyResult:
    """Result of disassembly operation."""
    instructions: List[Instruction]
    functions: List[Function]
    xrefs: List[XRef]
    strings_found: List[Tuple[int, str]]
    suspicious_patterns: List[str]
    architecture: str
    base_address: int
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()


# Known suspicious instruction patterns
SUSPICIOUS_PATTERNS = {
    # Self-modifying code indicators
    "pushad": "PUSHAD - Common in packers/shellcode",
    "popad": "POPAD - Common in packers/shellcode",
    # Anti-debug
    "int 3": "INT 3 - Debugger breakpoint",
    "int 0x2d": "INT 0x2D - Anti-debug technique",
    "rdtsc": "RDTSC - Timing check (anti-debug)",
    "cpuid": "CPUID - Can detect VM/hypervisor",
    # Shellcode indicators
    "call $+5": "Near call to self - Common in shellcode",
    "fstenv": "FSTENV - Shellcode GetPC technique",
    "fnstenv": "FNSTENV - Shellcode GetPC technique",
    # Process injection
    "syscall": "SYSCALL - Direct system call",
    "sysenter": "SYSENTER - Direct system call",
}


class Disassembler:
    """
    x86/x64 Disassembler using Capstone engine.
    
    Provides:
    - Linear and recursive disassembly
    - Function identification
    - Cross-reference analysis
    - Suspicious pattern detection
    - String extraction from code
    
    Usage:
        disasm = Disassembler(arch='x64')
        result = disasm.disassemble(code_bytes, base_address=0x401000)
        for insn in result.instructions:
            print(insn)
    """
    
    def __init__(self, arch: str = 'x64'):
        """
        Initialize disassembler.
        
        Args:
            arch: Architecture - 'x86' or 'x64'
        """
        self._arch = arch
        self._md = None
        self._initialize()
    
    @property
    def available(self) -> bool:
        """Check if Capstone is available."""
        return HAS_CAPSTONE
    
    def _initialize(self):
        """Initialize Capstone engine."""
        if not HAS_CAPSTONE:
            logger.warning("Capstone not installed. Run: pip install capstone")
            return
        
        mode = CS_MODE_64 if self._arch == 'x64' else CS_MODE_32
        self._md = Cs(CS_ARCH_X86, mode)
        self._md.detail = True
    
    def set_architecture(self, arch: str):
        """Set disassembler architecture."""
        self._arch = arch
        self._initialize()
    
    def disassemble(self, code: bytes, base_address: int = 0, 
                    max_instructions: int = 0) -> DisassemblyResult:
        """
        Disassemble code bytes.
        
        Args:
            code: Raw bytes to disassemble
            base_address: Base address for the code
            max_instructions: Maximum instructions to disassemble (0 = all)
            
        Returns:
            DisassemblyResult with all analysis
        """
        if not HAS_CAPSTONE or not self._md:
            return DisassemblyResult(
                instructions=[],
                functions=[],
                xrefs=[],
                strings_found=[],
                suspicious_patterns=["Capstone not available"],
                architecture=self._arch,
                base_address=base_address
            )
        
        instructions = []
        xrefs = []
        suspicious = []
        strings_found = []
        
        count = 0
        for insn in self._md.disasm(code, base_address):
            if max_instructions > 0 and count >= max_instructions:
                break
            
            # Classify instruction
            insn_type = self._classify_instruction(insn)
            target = self._get_target_address(insn)
            
            # Check for suspicious patterns
            full_insn = f"{insn.mnemonic} {insn.op_str}".lower()
            for pattern, description in SUSPICIOUS_PATTERNS.items():
                if pattern in full_insn:
                    suspicious.append(f"{insn.address:08X}: {description}")
            
            # Create instruction object
            inst = Instruction(
                address=insn.address,
                size=insn.size,
                mnemonic=insn.mnemonic,
                op_str=insn.op_str,
                bytes_hex=insn.bytes.hex(),
                instruction_type=insn_type,
                is_control_flow=insn_type in (
                    InstructionType.CALL, InstructionType.JUMP,
                    InstructionType.CONDITIONAL_JUMP, InstructionType.RET
                ),
                target_address=target
            )
            instructions.append(inst)
            
            # Track cross-references
            if target and insn_type in (InstructionType.CALL, InstructionType.JUMP, 
                                         InstructionType.CONDITIONAL_JUMP):
                xref_type = "call" if insn_type == InstructionType.CALL else "jump"
                xrefs.append(XRef(from_addr=insn.address, to_addr=target, xref_type=xref_type))
            
            count += 1
        
        # Identify functions
        functions = self._identify_functions(instructions, xrefs)
        
        # Extract strings
        strings_found = self._extract_strings_from_code(code, base_address)
        
        return DisassemblyResult(
            instructions=instructions,
            functions=functions,
            xrefs=xrefs,
            strings_found=strings_found,
            suspicious_patterns=suspicious,
            architecture=self._arch,
            base_address=base_address
        )
    
    def disassemble_at(self, code: bytes, offset: int, base_address: int,
                       count: int = 20) -> List[Instruction]:
        """Disassemble starting at specific offset."""
        if offset >= len(code):
            return []
        
        result = self.disassemble(
            code[offset:],
            base_address + offset,
            max_instructions=count
        )
        return result.instructions
    
    def disassemble_function(self, code: bytes, start_offset: int, 
                             base_address: int) -> List[Instruction]:
        """
        Disassemble a complete function using recursive descent.
        Stops at RET or when leaving function boundaries.
        """
        if not HAS_CAPSTONE or not self._md:
            return []
        
        instructions = []
        visited = set()
        to_visit = [start_offset]
        
        while to_visit:
            offset = to_visit.pop()
            if offset in visited or offset < 0 or offset >= len(code):
                continue
            
            visited.add(offset)
            addr = base_address + offset
            
            # Disassemble one instruction
            for insn in self._md.disasm(code[offset:], addr, count=1):
                insn_type = self._classify_instruction(insn)
                target = self._get_target_address(insn)
                
                inst = Instruction(
                    address=insn.address,
                    size=insn.size,
                    mnemonic=insn.mnemonic,
                    op_str=insn.op_str,
                    bytes_hex=insn.bytes.hex(),
                    instruction_type=insn_type,
                    is_control_flow=insn_type in (
                        InstructionType.CALL, InstructionType.JUMP,
                        InstructionType.CONDITIONAL_JUMP, InstructionType.RET
                    ),
                    target_address=target
                )
                instructions.append(inst)
                
                # Handle control flow
                if insn_type == InstructionType.RET:
                    # End of function
                    continue
                elif insn_type == InstructionType.JUMP:
                    # Unconditional jump - follow target only
                    if target:
                        target_offset = target - base_address
                        if 0 <= target_offset < len(code):
                            to_visit.append(target_offset)
                elif insn_type == InstructionType.CONDITIONAL_JUMP:
                    # Conditional - follow both paths
                    to_visit.append(offset + insn.size)
                    if target:
                        target_offset = target - base_address
                        if 0 <= target_offset < len(code):
                            to_visit.append(target_offset)
                else:
                    # Normal instruction - continue linearly
                    to_visit.append(offset + insn.size)
        
        # Sort by address
        instructions.sort(key=lambda x: x.address)
        return instructions
    
    def _classify_instruction(self, insn) -> InstructionType:
        """Classify instruction type."""
        mnemonic = insn.mnemonic.lower()
        
        # Check groups
        if CS_GRP_CALL in insn.groups:
            return InstructionType.CALL
        if CS_GRP_RET in insn.groups:
            return InstructionType.RET
        if CS_GRP_INT in insn.groups:
            return InstructionType.INT
        if CS_GRP_JUMP in insn.groups:
            # Distinguish conditional from unconditional
            if mnemonic in ('jmp', 'ljmp'):
                return InstructionType.JUMP
            return InstructionType.CONDITIONAL_JUMP
        
        # Check specific mnemonics
        if mnemonic == 'nop':
            return InstructionType.NOP
        if mnemonic.startswith('push'):
            return InstructionType.PUSH
        if mnemonic.startswith('pop'):
            return InstructionType.POP
        if mnemonic.startswith('mov'):
            return InstructionType.MOV
        if mnemonic == 'cmp':
            return InstructionType.CMP
        if mnemonic == 'test':
            return InstructionType.TEST
        if mnemonic == 'lea':
            return InstructionType.LEA
        if mnemonic in ('syscall', 'sysenter'):
            return InstructionType.SYSCALL
        
        # Check for suspicious
        if mnemonic in ('pushad', 'popad', 'pushfd', 'popfd'):
            return InstructionType.SUSPICIOUS
        
        return InstructionType.NORMAL
    
    def _get_target_address(self, insn) -> Optional[int]:
        """Extract target address from control flow instruction."""
        if not insn.operands:
            return None
        
        op = insn.operands[0]
        
        if op.type == CS_OP_IMM:
            return op.imm
        
        # For RIP/EIP-relative addressing
        if op.type == CS_OP_MEM:
            if self._arch == 'x64' and op.mem.base == X86_REG_RIP:
                return insn.address + insn.size + op.mem.disp
            elif self._arch == 'x86' and op.mem.base == X86_REG_EIP:
                return insn.address + insn.size + op.mem.disp
        
        return None
    
    def _identify_functions(self, instructions: List[Instruction], 
                            xrefs: List[XRef]) -> List[Function]:
        """Identify function boundaries from instructions and xrefs."""
        functions = []
        
        if not instructions:
            return functions
        
        # Find function starts from call targets
        func_starts: Set[int] = set()
        for xref in xrefs:
            if xref.xref_type == "call":
                func_starts.add(xref.to_addr)
        
        # Also consider first instruction as function start
        func_starts.add(instructions[0].address)
        
        # Build instruction map
        insn_map = {insn.address: insn for insn in instructions}
        
        # Find function boundaries
        for start in sorted(func_starts):
            if start not in insn_map:
                continue
            
            # Find end (next function start or RET)
            end = start
            func_instructions = []
            
            addr = start
            while addr in insn_map:
                insn = insn_map[addr]
                func_instructions.append(insn)
                end = addr + insn.size
                
                if insn.is_ret:
                    break
                
                # Check if next address is another function start
                next_addr = addr + insn.size
                if next_addr in func_starts and next_addr != start:
                    break
                
                addr = next_addr
            
            if func_instructions:
                func = Function(
                    start_address=start,
                    end_address=end,
                    name=f"sub_{start:08X}",
                    instructions=func_instructions
                )
                
                # Find calls made by this function
                for insn in func_instructions:
                    if insn.is_call and insn.target_address:
                        func.calls_to.append(insn.target_address)
                
                functions.append(func)
        
        # Update called_from for each function
        func_map = {f.start_address: f for f in functions}
        for func in functions:
            for target in func.calls_to:
                if target in func_map:
                    func_map[target].called_from.append(func.start_address)
        
        return functions
    
    def _extract_strings_from_code(self, code: bytes, base_address: int,
                                   min_length: int = 4) -> List[Tuple[int, str]]:
        """Extract ASCII strings from code."""
        strings = []
        current = []
        start = 0
        
        for i, byte in enumerate(code):
            if 32 <= byte < 127:
                if not current:
                    start = i
                current.append(chr(byte))
            else:
                if len(current) >= min_length:
                    strings.append((base_address + start, ''.join(current)))
                current = []
        
        return strings
    
    def get_instruction_at(self, code: bytes, offset: int, 
                           base_address: int) -> Optional[Instruction]:
        """Get single instruction at offset."""
        result = self.disassemble(code[offset:], base_address + offset, max_instructions=1)
        return result.instructions[0] if result.instructions else None
    
    def find_pattern(self, code: bytes, pattern: bytes, 
                     base_address: int = 0) -> List[int]:
        """Find all occurrences of byte pattern."""
        addresses = []
        offset = 0
        while True:
            pos = code.find(pattern, offset)
            if pos == -1:
                break
            addresses.append(base_address + pos)
            offset = pos + 1
        return addresses
    
    def find_calls_to(self, code: bytes, target: int, 
                      base_address: int) -> List[int]:
        """Find all CALL instructions targeting specific address."""
        result = self.disassemble(code, base_address)
        return [insn.address for insn in result.instructions 
                if insn.is_call and insn.target_address == target]
    
    def get_control_flow_graph(self, instructions: List[Instruction]) -> Dict[int, List[int]]:
        """
        Build a basic control flow graph.
        
        Returns dict mapping instruction address to list of successor addresses.
        """
        cfg = {}
        insn_map = {insn.address: insn for insn in instructions}
        
        for insn in instructions:
            successors = []
            
            if insn.instruction_type == InstructionType.RET:
                # No successors
                pass
            elif insn.instruction_type == InstructionType.JUMP:
                # Only follow jump target
                if insn.target_address and insn.target_address in insn_map:
                    successors.append(insn.target_address)
            elif insn.instruction_type == InstructionType.CONDITIONAL_JUMP:
                # Follow both paths
                next_addr = insn.address + insn.size
                if next_addr in insn_map:
                    successors.append(next_addr)
                if insn.target_address and insn.target_address in insn_map:
                    successors.append(insn.target_address)
            else:
                # Normal flow to next instruction
                next_addr = insn.address + insn.size
                if next_addr in insn_map:
                    successors.append(next_addr)
            
            cfg[insn.address] = successors
        
        return cfg
    
    def format_listing(self, instructions: List[Instruction], 
                       show_bytes: bool = True) -> str:
        """Format instructions as assembly listing."""
        lines = []
        for insn in instructions:
            if show_bytes:
                line = f"{insn.address:08X}  {insn.bytes_hex:<20}  {insn.mnemonic:<8} {insn.op_str}"
            else:
                line = f"{insn.address:08X}  {insn.mnemonic:<8} {insn.op_str}"
            
            if insn.comment:
                line += f"  ; {insn.comment}"
            
            lines.append(line)
        
        return '\n'.join(lines)


def disassemble_shellcode(shellcode: bytes, arch: str = 'x64') -> str:
    """
    Convenience function to disassemble shellcode.
    
    Args:
        shellcode: Raw shellcode bytes
        arch: 'x86' or 'x64'
        
    Returns:
        Formatted disassembly string
    """
    disasm = Disassembler(arch=arch)
    result = disasm.disassemble(shellcode, base_address=0)
    return disasm.format_listing(result.instructions)


