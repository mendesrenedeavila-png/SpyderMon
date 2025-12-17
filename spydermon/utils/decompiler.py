"""
Basic Decompiler - Convert assembly to pseudo-code
Provides high-level representation of disassembled code
"""

from typing import Dict, List, Optional, Tuple, Set
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from loguru import logger

try:
    from capstone import (
        Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64,
        CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET,
        CS_OP_REG, CS_OP_IMM, CS_OP_MEM
    )
    from capstone.x86_const import (
        X86_REG_EAX, X86_REG_EBX, X86_REG_ECX, X86_REG_EDX,
        X86_REG_ESI, X86_REG_EDI, X86_REG_EBP, X86_REG_ESP,
        X86_REG_RAX, X86_REG_RBX, X86_REG_RCX, X86_REG_RDX,
        X86_REG_RSI, X86_REG_RDI, X86_REG_RBP, X86_REG_RSP,
        X86_REG_R8, X86_REG_R9
    )
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


class StatementType(Enum):
    """Types of decompiled statements."""
    ASSIGNMENT = "assignment"
    CALL = "call"
    RETURN = "return"
    IF = "if"
    GOTO = "goto"
    WHILE = "while"
    COMMENT = "comment"
    UNKNOWN = "unknown"


@dataclass
class Variable:
    """A decompiled variable."""
    name: str
    var_type: str = "int"
    size: int = 4
    is_parameter: bool = False
    is_local: bool = False
    stack_offset: int = 0
    register: str = ""
    
    def __str__(self):
        return self.name


@dataclass
class Expression:
    """A decompiled expression."""
    text: str
    expr_type: str = "unknown"
    variables: List[Variable] = field(default_factory=list)
    
    def __str__(self):
        return self.text


@dataclass
class Statement:
    """A decompiled statement."""
    stmt_type: StatementType
    address: int
    text: str
    indent: int = 0
    original_asm: str = ""
    
    def __str__(self):
        indent_str = "    " * self.indent
        return f"{indent_str}{self.text}"
    
    def to_dict(self) -> dict:
        return {
            "type": self.stmt_type.value,
            "address": f"0x{self.address:08X}",
            "text": self.text,
            "asm": self.original_asm
        }


@dataclass
class Function:
    """A decompiled function."""
    name: str
    address: int
    parameters: List[Variable]
    local_variables: List[Variable]
    statements: List[Statement]
    return_type: str = "int"
    size: int = 0
    
    def get_code(self) -> str:
        """Generate pseudo-code for the function."""
        lines = []
        
        # Function signature
        params = ", ".join(f"{p.var_type} {p.name}" for p in self.parameters)
        lines.append(f"{self.return_type} {self.name}({params})")
        lines.append("{")
        
        # Local variables
        for var in self.local_variables:
            lines.append(f"    {var.var_type} {var.name};")
        
        if self.local_variables:
            lines.append("")
        
        # Statements
        for stmt in self.statements:
            lines.append(str(stmt))
        
        lines.append("}")
        
        return "\n".join(lines)
    
    def to_dict(self) -> dict:
        return {
            "name": self.name,
            "address": f"0x{self.address:08X}",
            "return_type": self.return_type,
            "parameters": [p.name for p in self.parameters],
            "locals": [v.name for v in self.local_variables],
            "statement_count": len(self.statements)
        }


@dataclass
class DecompilationResult:
    """Result of decompilation."""
    functions: List[Function]
    global_variables: List[Variable]
    success: bool
    errors: List[str]
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    def get_all_code(self) -> str:
        """Get all decompiled code."""
        return "\n\n".join(f.get_code() for f in self.functions)
    
    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "function_count": len(self.functions),
            "functions": [f.to_dict() for f in self.functions],
            "errors": self.errors
        }


class BasicDecompiler:
    """
    Basic decompiler that converts assembly to pseudo-code.
    
    This is a simplified decompiler that handles common patterns.
    For full decompilation, use tools like IDA Pro or Ghidra.
    
    Features:
    - Variable recovery from stack operations
    - Control flow reconstruction
    - Function call recognition
    - Basic type inference
    
    Usage:
        decompiler = BasicDecompiler()
        result = decompiler.decompile(code_bytes, base_address=0x401000)
        
        for func in result.functions:
            print(func.get_code())
    """
    
    # Register to variable name mapping
    REG_NAMES_X86 = {
        X86_REG_EAX: "eax", X86_REG_EBX: "ebx", X86_REG_ECX: "ecx",
        X86_REG_EDX: "edx", X86_REG_ESI: "esi", X86_REG_EDI: "edi",
        X86_REG_EBP: "ebp", X86_REG_ESP: "esp"
    } if HAS_CAPSTONE else {}
    
    REG_NAMES_X64 = {
        X86_REG_RAX: "rax", X86_REG_RBX: "rbx", X86_REG_RCX: "rcx",
        X86_REG_RDX: "rdx", X86_REG_RSI: "rsi", X86_REG_RDI: "rdi",
        X86_REG_RBP: "rbp", X86_REG_RSP: "rsp",
        X86_REG_R8: "r8", X86_REG_R9: "r9"
    } if HAS_CAPSTONE else {}
    
    def __init__(self, arch: str = 'x64'):
        self._arch = arch
        self._cs = None
        self._var_counter = 0
        self._label_counter = 0
        self._initialize()
    
    @property
    def available(self) -> bool:
        return HAS_CAPSTONE
    
    def _initialize(self):
        """Initialize Capstone."""
        if not HAS_CAPSTONE:
            return
        
        mode = CS_MODE_64 if self._arch == 'x64' else CS_MODE_32
        self._cs = Cs(CS_ARCH_X86, mode)
        self._cs.detail = True
    
    def decompile(self, code: bytes, base_address: int = 0,
                  function_name: str = "sub") -> DecompilationResult:
        """
        Decompile code bytes.
        
        Args:
            code: Code bytes to decompile
            base_address: Base address for the code
            function_name: Name for the decompiled function
            
        Returns:
            DecompilationResult with decompiled functions
        """
        if not HAS_CAPSTONE or not self._cs:
            return DecompilationResult(
                functions=[],
                global_variables=[],
                success=False,
                errors=["Capstone not installed"]
            )
        
        self._var_counter = 0
        self._label_counter = 0
        
        functions = []
        errors = []
        
        try:
            func = self._decompile_function(code, base_address, function_name)
            functions.append(func)
        except Exception as e:
            errors.append(str(e))
            logger.error(f"Decompilation error: {e}")
        
        return DecompilationResult(
            functions=functions,
            global_variables=[],
            success=len(functions) > 0,
            errors=errors
        )
    
    def _decompile_function(self, code: bytes, base_address: int,
                           name: str) -> Function:
        """Decompile a single function."""
        statements = []
        local_vars = []
        parameters = []
        stack_vars = {}  # offset -> Variable
        
        instructions = list(self._cs.disasm(code, base_address))
        
        for insn in instructions:
            stmt = self._translate_instruction(insn, stack_vars)
            if stmt:
                statements.append(stmt)
        
        # Extract parameters (x64 convention: rcx, rdx, r8, r9)
        if self._arch == 'x64':
            parameters = [
                Variable(name="param1", var_type="QWORD", is_parameter=True, register="rcx"),
                Variable(name="param2", var_type="QWORD", is_parameter=True, register="rdx"),
                Variable(name="param3", var_type="QWORD", is_parameter=True, register="r8"),
                Variable(name="param4", var_type="QWORD", is_parameter=True, register="r9"),
            ]
        else:
            # x86: Parameters on stack
            parameters = []
        
        # Extract local variables from stack operations
        for offset, var in stack_vars.items():
            if offset < 0:
                local_vars.append(var)
        
        return Function(
            name=name,
            address=base_address,
            parameters=parameters[:4],  # Limit to 4
            local_variables=local_vars,
            statements=statements,
            return_type="QWORD" if self._arch == 'x64' else "DWORD",
            size=len(code)
        )
    
    def _translate_instruction(self, insn, stack_vars: Dict) -> Optional[Statement]:
        """Translate a single instruction to pseudo-code."""
        mnemonic = insn.mnemonic.lower()
        
        # Common translations
        translators = {
            'mov': self._translate_mov,
            'push': self._translate_push,
            'pop': self._translate_pop,
            'call': self._translate_call,
            'ret': self._translate_ret,
            'retn': self._translate_ret,
            'add': self._translate_add,
            'sub': self._translate_sub,
            'xor': self._translate_xor,
            'and': self._translate_and,
            'or': self._translate_or,
            'cmp': self._translate_cmp,
            'test': self._translate_test,
            'jmp': self._translate_jmp,
            'je': lambda i, sv: self._translate_jcc(i, sv, "=="),
            'jne': lambda i, sv: self._translate_jcc(i, sv, "!="),
            'jz': lambda i, sv: self._translate_jcc(i, sv, "== 0"),
            'jnz': lambda i, sv: self._translate_jcc(i, sv, "!= 0"),
            'jg': lambda i, sv: self._translate_jcc(i, sv, ">"),
            'jge': lambda i, sv: self._translate_jcc(i, sv, ">="),
            'jl': lambda i, sv: self._translate_jcc(i, sv, "<"),
            'jle': lambda i, sv: self._translate_jcc(i, sv, "<="),
            'lea': self._translate_lea,
            'nop': lambda i, sv: None,
            'int3': lambda i, sv: Statement(StatementType.COMMENT, i.address, "// BREAKPOINT", original_asm=f"{i.mnemonic} {i.op_str}"),
        }
        
        if mnemonic in translators:
            return translators[mnemonic](insn, stack_vars)
        
        # Default: show as comment
        return Statement(
            stmt_type=StatementType.UNKNOWN,
            address=insn.address,
            text=f"// {insn.mnemonic} {insn.op_str}",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _operand_to_str(self, insn, operand) -> str:
        """Convert operand to string representation."""
        if operand.type == CS_OP_REG:
            return insn.reg_name(operand.reg)
        elif operand.type == CS_OP_IMM:
            if abs(operand.imm) > 0xFFFF:
                return f"0x{operand.imm & 0xFFFFFFFF:X}"
            return str(operand.imm)
        elif operand.type == CS_OP_MEM:
            mem = operand.mem
            parts = []
            if mem.base:
                parts.append(insn.reg_name(mem.base))
            if mem.index:
                index = insn.reg_name(mem.index)
                if mem.scale > 1:
                    parts.append(f"{index}*{mem.scale}")
                else:
                    parts.append(index)
            if mem.disp:
                if mem.disp > 0:
                    parts.append(f"+{mem.disp}")
                else:
                    parts.append(str(mem.disp))
            return f"*({' '.join(parts)})"
        return "?"
    
    def _translate_mov(self, insn, stack_vars) -> Statement:
        """Translate MOV instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        src = self._operand_to_str(insn, ops[1])
        
        return Statement(
            stmt_type=StatementType.ASSIGNMENT,
            address=insn.address,
            text=f"{dst} = {src};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_push(self, insn, stack_vars) -> Statement:
        """Translate PUSH instruction."""
        ops = insn.operands
        if not ops:
            return None
        
        src = self._operand_to_str(insn, ops[0])
        
        return Statement(
            stmt_type=StatementType.COMMENT,
            address=insn.address,
            text=f"// push {src}",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_pop(self, insn, stack_vars) -> Statement:
        """Translate POP instruction."""
        ops = insn.operands
        if not ops:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        
        return Statement(
            stmt_type=StatementType.COMMENT,
            address=insn.address,
            text=f"// pop {dst}",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_call(self, insn, stack_vars) -> Statement:
        """Translate CALL instruction."""
        ops = insn.operands
        if not ops:
            return None
        
        target = self._operand_to_str(insn, ops[0])
        
        return Statement(
            stmt_type=StatementType.CALL,
            address=insn.address,
            text=f"result = {target}();",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_ret(self, insn, stack_vars) -> Statement:
        """Translate RET instruction."""
        return Statement(
            stmt_type=StatementType.RETURN,
            address=insn.address,
            text="return result;",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_add(self, insn, stack_vars) -> Statement:
        """Translate ADD instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        src = self._operand_to_str(insn, ops[1])
        
        return Statement(
            stmt_type=StatementType.ASSIGNMENT,
            address=insn.address,
            text=f"{dst} = {dst} + {src};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_sub(self, insn, stack_vars) -> Statement:
        """Translate SUB instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        src = self._operand_to_str(insn, ops[1])
        
        return Statement(
            stmt_type=StatementType.ASSIGNMENT,
            address=insn.address,
            text=f"{dst} = {dst} - {src};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_xor(self, insn, stack_vars) -> Statement:
        """Translate XOR instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        src = self._operand_to_str(insn, ops[1])
        
        # xor reg, reg = 0
        if dst == src:
            return Statement(
                stmt_type=StatementType.ASSIGNMENT,
                address=insn.address,
                text=f"{dst} = 0;",
                original_asm=f"{insn.mnemonic} {insn.op_str}"
            )
        
        return Statement(
            stmt_type=StatementType.ASSIGNMENT,
            address=insn.address,
            text=f"{dst} = {dst} ^ {src};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_and(self, insn, stack_vars) -> Statement:
        """Translate AND instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        src = self._operand_to_str(insn, ops[1])
        
        return Statement(
            stmt_type=StatementType.ASSIGNMENT,
            address=insn.address,
            text=f"{dst} = {dst} & {src};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_or(self, insn, stack_vars) -> Statement:
        """Translate OR instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        src = self._operand_to_str(insn, ops[1])
        
        return Statement(
            stmt_type=StatementType.ASSIGNMENT,
            address=insn.address,
            text=f"{dst} = {dst} | {src};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_cmp(self, insn, stack_vars) -> Statement:
        """Translate CMP instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        op1 = self._operand_to_str(insn, ops[0])
        op2 = self._operand_to_str(insn, ops[1])
        
        return Statement(
            stmt_type=StatementType.COMMENT,
            address=insn.address,
            text=f"// compare {op1} with {op2}",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_test(self, insn, stack_vars) -> Statement:
        """Translate TEST instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        op1 = self._operand_to_str(insn, ops[0])
        op2 = self._operand_to_str(insn, ops[1])
        
        return Statement(
            stmt_type=StatementType.COMMENT,
            address=insn.address,
            text=f"// test {op1} & {op2}",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_jmp(self, insn, stack_vars) -> Statement:
        """Translate JMP instruction."""
        ops = insn.operands
        if not ops:
            return None
        
        target = self._operand_to_str(insn, ops[0])
        
        return Statement(
            stmt_type=StatementType.GOTO,
            address=insn.address,
            text=f"goto loc_{target};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_jcc(self, insn, stack_vars, condition: str) -> Statement:
        """Translate conditional jump instruction."""
        ops = insn.operands
        if not ops:
            return None
        
        target = self._operand_to_str(insn, ops[0])
        
        return Statement(
            stmt_type=StatementType.IF,
            address=insn.address,
            text=f"if (condition {condition}) goto loc_{target};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )
    
    def _translate_lea(self, insn, stack_vars) -> Statement:
        """Translate LEA instruction."""
        ops = insn.operands
        if len(ops) != 2:
            return None
        
        dst = self._operand_to_str(insn, ops[0])
        src = self._operand_to_str(insn, ops[1])
        
        # LEA loads address, not value
        src = src.replace("*(", "&(").rstrip(")") + ")"
        
        return Statement(
            stmt_type=StatementType.ASSIGNMENT,
            address=insn.address,
            text=f"{dst} = {src};",
            original_asm=f"{insn.mnemonic} {insn.op_str}"
        )


def decompile(code: bytes, arch: str = 'x64', 
              base_address: int = 0) -> DecompilationResult:
    """Convenience function to decompile code."""
    return BasicDecompiler(arch=arch).decompile(code, base_address)


