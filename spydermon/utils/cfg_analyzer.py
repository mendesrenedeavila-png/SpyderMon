"""
Control Flow Graph Analyzer - Build and analyze CFG from binary code
Identifies basic blocks, loops, and code patterns
"""

from typing import Dict, List, Optional, Set, Tuple
from dataclasses import dataclass, field
from datetime import datetime
import json
from loguru import logger

try:
    from capstone import (
        Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64,
        CS_GRP_JUMP, CS_GRP_CALL, CS_GRP_RET,
        CS_OP_IMM
    )
    HAS_CAPSTONE = True
except ImportError:
    HAS_CAPSTONE = False


@dataclass
class BasicBlock:
    """A basic block in the CFG."""
    start_addr: int
    end_addr: int
    instructions: List[dict] = field(default_factory=list)
    successors: List[int] = field(default_factory=list)
    predecessors: List[int] = field(default_factory=list)
    is_entry: bool = False
    is_exit: bool = False
    block_type: str = "normal"  # normal, call, loop_header, switch
    
    @property
    def size(self) -> int:
        return self.end_addr - self.start_addr
    
    @property
    def instruction_count(self) -> int:
        return len(self.instructions)
    
    def to_dict(self) -> dict:
        return {
            "start": f"0x{self.start_addr:08X}",
            "end": f"0x{self.end_addr:08X}",
            "size": self.size,
            "instruction_count": self.instruction_count,
            "successors": [f"0x{s:08X}" for s in self.successors],
            "predecessors": [f"0x{p:08X}" for p in self.predecessors],
            "is_entry": self.is_entry,
            "is_exit": self.is_exit,
            "type": self.block_type
        }


@dataclass
class Edge:
    """An edge in the CFG."""
    source: int
    target: int
    edge_type: str = "normal"  # normal, true, false, call, return
    
    def to_dict(self) -> dict:
        return {
            "source": f"0x{self.source:08X}",
            "target": f"0x{self.target:08X}",
            "type": self.edge_type
        }


@dataclass
class Loop:
    """A detected loop in the CFG."""
    header: int
    body: Set[int]
    back_edges: List[Edge]
    loop_type: str = "natural"  # natural, irreducible
    
    @property
    def size(self) -> int:
        return len(self.body)
    
    def to_dict(self) -> dict:
        return {
            "header": f"0x{self.header:08X}",
            "body_blocks": len(self.body),
            "type": self.loop_type
        }


@dataclass
class CFGAnalysisResult:
    """Result of CFG analysis."""
    blocks: Dict[int, BasicBlock]
    edges: List[Edge]
    loops: List[Loop]
    entry_points: List[int]
    exit_points: List[int]
    call_targets: Set[int]
    complexity: int  # Cyclomatic complexity
    is_obfuscated: bool = False
    obfuscation_indicators: List[str] = field(default_factory=list)
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def block_count(self) -> int:
        return len(self.blocks)
    
    @property
    def edge_count(self) -> int:
        return len(self.edges)
    
    @property
    def loop_count(self) -> int:
        return len(self.loops)
    
    def to_dict(self) -> dict:
        return {
            "blocks": self.block_count,
            "edges": self.edge_count,
            "loops": self.loop_count,
            "entry_points": [f"0x{e:08X}" for e in self.entry_points],
            "exit_points": [f"0x{e:08X}" for e in self.exit_points],
            "cyclomatic_complexity": self.complexity,
            "is_obfuscated": self.is_obfuscated,
            "obfuscation_indicators": self.obfuscation_indicators
        }
    
    def to_mermaid(self) -> str:
        """Generate Mermaid diagram syntax for the CFG."""
        lines = ["graph TD"]
        
        for addr, block in self.blocks.items():
            # Node
            label = f"0x{addr:08X}"
            if block.is_entry:
                label = "ENTRY"
            elif block.is_exit:
                label = "EXIT"
            
            node_id = f"B{addr:X}"
            lines.append(f'    {node_id}["{label}<br/>{block.instruction_count} insns"]')
        
        for edge in self.edges:
            src = f"B{edge.source:X}"
            tgt = f"B{edge.target:X}"
            
            if edge.edge_type == "true":
                lines.append(f"    {src} -->|T| {tgt}")
            elif edge.edge_type == "false":
                lines.append(f"    {src} -->|F| {tgt}")
            elif edge.edge_type == "call":
                lines.append(f"    {src} -.->|call| {tgt}")
            else:
                lines.append(f"    {src} --> {tgt}")
        
        return '\n'.join(lines)
    
    def to_dot(self) -> str:
        """Generate DOT (Graphviz) syntax for the CFG."""
        lines = [
            "digraph CFG {",
            "    node [shape=box, fontname=Consolas];",
            "    edge [fontname=Consolas, fontsize=10];",
        ]
        
        # Nodes
        for addr, block in self.blocks.items():
            label = f"0x{addr:08X}\\n{block.instruction_count} insns"
            
            attrs = []
            if block.is_entry:
                attrs.append("fillcolor=green")
                attrs.append("style=filled")
            elif block.is_exit:
                attrs.append("fillcolor=red")
                attrs.append("style=filled")
            elif block.block_type == "loop_header":
                attrs.append("fillcolor=yellow")
                attrs.append("style=filled")
            
            attr_str = ", ".join(attrs) if attrs else ""
            lines.append(f'    B{addr:X} [label="{label}" {attr_str}];')
        
        # Edges
        for edge in self.edges:
            attrs = []
            if edge.edge_type == "true":
                attrs.append('label="T"')
                attrs.append("color=green")
            elif edge.edge_type == "false":
                attrs.append('label="F"')
                attrs.append("color=red")
            elif edge.edge_type == "call":
                attrs.append("style=dashed")
            
            attr_str = f"[{', '.join(attrs)}]" if attrs else ""
            lines.append(f"    B{edge.source:X} -> B{edge.target:X} {attr_str};")
        
        lines.append("}")
        return '\n'.join(lines)


class CFGAnalyzer:
    """
    Analyze binary code to build Control Flow Graph.
    
    Features:
    - Basic block identification
    - Edge detection and classification
    - Loop detection
    - Cyclomatic complexity calculation
    - Obfuscation detection
    
    Usage:
        analyzer = CFGAnalyzer(arch='x64')
        result = analyzer.analyze(code_bytes, base_address=0x401000)
        
        # Get blocks
        for addr, block in result.blocks.items():
            print(f"Block at 0x{addr:X}: {block.instruction_count} instructions")
        
        # Export as DOT
        dot = result.to_dot()
    """
    
    def __init__(self, arch: str = 'x64'):
        self._arch = arch
        self._cs = None
        self._initialize()
    
    @property
    def available(self) -> bool:
        return HAS_CAPSTONE
    
    def _initialize(self):
        """Initialize Capstone disassembler."""
        if not HAS_CAPSTONE:
            logger.warning("Capstone not installed. CFG analysis unavailable.")
            return
        
        mode = CS_MODE_64 if self._arch == 'x64' else CS_MODE_32
        self._cs = Cs(CS_ARCH_X86, mode)
        self._cs.detail = True
    
    def analyze(self, code: bytes, base_address: int = 0) -> CFGAnalysisResult:
        """
        Analyze code and build CFG.
        
        Args:
            code: Raw code bytes
            base_address: Base address for the code
            
        Returns:
            CFGAnalysisResult with complete CFG
        """
        if not HAS_CAPSTONE or not self._cs:
            return CFGAnalysisResult(
                blocks={},
                edges=[],
                loops=[],
                entry_points=[],
                exit_points=[],
                call_targets=set(),
                complexity=0
            )
        
        # Step 1: Find leaders (block starts)
        leaders = self._find_leaders(code, base_address)
        
        # Step 2: Build basic blocks
        blocks = self._build_blocks(code, base_address, leaders)
        
        # Step 3: Connect blocks and create edges
        edges = self._create_edges(blocks)
        
        # Step 4: Find loops
        loops = self._detect_loops(blocks, edges)
        
        # Step 5: Identify entry/exit points
        entry_points = [addr for addr, block in blocks.items() if block.is_entry]
        exit_points = [addr for addr, block in blocks.items() if block.is_exit]
        
        # Step 6: Find call targets
        call_targets = self._find_call_targets(blocks)
        
        # Step 7: Calculate complexity
        complexity = self._calculate_complexity(blocks, edges)
        
        # Step 8: Detect obfuscation
        obfuscated, indicators = self._detect_obfuscation(blocks, edges, loops)
        
        # Mark loop headers
        for loop in loops:
            if loop.header in blocks:
                blocks[loop.header].block_type = "loop_header"
        
        return CFGAnalysisResult(
            blocks=blocks,
            edges=edges,
            loops=loops,
            entry_points=entry_points,
            exit_points=exit_points,
            call_targets=call_targets,
            complexity=complexity,
            is_obfuscated=obfuscated,
            obfuscation_indicators=indicators
        )
    
    def _find_leaders(self, code: bytes, base_address: int) -> Set[int]:
        """Find all basic block leaders."""
        leaders = {base_address}  # First instruction is always a leader
        
        for insn in self._cs.disasm(code, base_address):
            next_addr = insn.address + insn.size
            
            # Check if this is a control flow instruction
            if CS_GRP_JUMP in insn.groups or CS_GRP_CALL in insn.groups:
                # Target is a leader
                for op in insn.operands:
                    if op.type == CS_OP_IMM:
                        leaders.add(op.imm)
                
                # Instruction after jump is a leader (for conditional jumps)
                if CS_GRP_CALL in insn.groups or self._is_conditional_jump(insn):
                    leaders.add(next_addr)
            
            # Ret ends a block
            if CS_GRP_RET in insn.groups:
                leaders.add(next_addr)
        
        return leaders
    
    def _build_blocks(self, code: bytes, base_address: int, 
                      leaders: Set[int]) -> Dict[int, BasicBlock]:
        """Build basic blocks from leaders."""
        blocks: Dict[int, BasicBlock] = {}
        current_block = None
        
        for insn in self._cs.disasm(code, base_address):
            # Start new block if this is a leader
            if insn.address in leaders:
                if current_block:
                    current_block.end_addr = insn.address
                
                current_block = BasicBlock(
                    start_addr=insn.address,
                    end_addr=insn.address,
                    is_entry=(insn.address == base_address)
                )
                blocks[insn.address] = current_block
            
            if current_block:
                current_block.instructions.append({
                    'address': insn.address,
                    'mnemonic': insn.mnemonic,
                    'op_str': insn.op_str,
                    'size': insn.size
                })
                current_block.end_addr = insn.address + insn.size
                
                # Mark exit blocks
                if CS_GRP_RET in insn.groups:
                    current_block.is_exit = True
        
        return blocks
    
    def _create_edges(self, blocks: Dict[int, BasicBlock]) -> List[Edge]:
        """Create edges between blocks."""
        edges = []
        
        for addr, block in blocks.items():
            if not block.instructions:
                continue
            
            last_insn = block.instructions[-1]
            next_addr = last_insn['address'] + last_insn['size']
            
            # Decode the last instruction again to get groups
            # (simplified - in practice we'd store this info)
            mnemonic = last_insn['mnemonic'].lower()
            
            # Unconditional jump
            if mnemonic == 'jmp':
                op_str = last_insn['op_str']
                target = self._parse_address(op_str)
                if target and target in blocks:
                    block.successors.append(target)
                    blocks[target].predecessors.append(addr)
                    edges.append(Edge(addr, target, "normal"))
            
            # Conditional jump
            elif mnemonic.startswith('j') and mnemonic != 'jmp':
                op_str = last_insn['op_str']
                target = self._parse_address(op_str)
                
                # False branch: fall through
                if next_addr in blocks:
                    block.successors.append(next_addr)
                    blocks[next_addr].predecessors.append(addr)
                    edges.append(Edge(addr, next_addr, "false"))
                
                # True branch: jump target
                if target and target in blocks:
                    block.successors.append(target)
                    blocks[target].predecessors.append(addr)
                    edges.append(Edge(addr, target, "true"))
            
            # Call instruction
            elif mnemonic == 'call':
                # Falls through after call
                if next_addr in blocks:
                    block.successors.append(next_addr)
                    blocks[next_addr].predecessors.append(addr)
                    edges.append(Edge(addr, next_addr, "normal"))
                
                op_str = last_insn['op_str']
                target = self._parse_address(op_str)
                if target and target in blocks:
                    edges.append(Edge(addr, target, "call"))
            
            # Return - no successors
            elif mnemonic in ('ret', 'retn'):
                pass
            
            # Normal instruction - fall through
            else:
                if next_addr in blocks:
                    block.successors.append(next_addr)
                    blocks[next_addr].predecessors.append(addr)
                    edges.append(Edge(addr, next_addr, "normal"))
        
        return edges
    
    def _detect_loops(self, blocks: Dict[int, BasicBlock], 
                      edges: List[Edge]) -> List[Loop]:
        """Detect loops using back-edge analysis."""
        loops = []
        
        # Find back edges (edges where target dominates source)
        # Simplified: assume back edge if target < source
        for edge in edges:
            if edge.target <= edge.source:
                # This is likely a back edge
                header = edge.target
                
                # Find all blocks in the loop
                body = self._find_loop_body(blocks, header, edge.source)
                
                loops.append(Loop(
                    header=header,
                    body=body,
                    back_edges=[edge]
                ))
        
        return loops
    
    def _find_loop_body(self, blocks: Dict[int, BasicBlock], 
                        header: int, back_edge_source: int) -> Set[int]:
        """Find all blocks belonging to a loop."""
        body = {header}
        worklist = [back_edge_source]
        
        while worklist:
            block_addr = worklist.pop()
            if block_addr in body:
                continue
            
            body.add(block_addr)
            
            if block_addr in blocks:
                for pred in blocks[block_addr].predecessors:
                    if pred not in body:
                        worklist.append(pred)
        
        return body
    
    def _find_call_targets(self, blocks: Dict[int, BasicBlock]) -> Set[int]:
        """Find all call targets."""
        targets = set()
        
        for block in blocks.values():
            for insn in block.instructions:
                if insn['mnemonic'].lower() == 'call':
                    target = self._parse_address(insn['op_str'])
                    if target:
                        targets.add(target)
        
        return targets
    
    def _calculate_complexity(self, blocks: Dict[int, BasicBlock], 
                              edges: List[Edge]) -> int:
        """Calculate cyclomatic complexity: E - N + 2P."""
        n = len(blocks)
        e = len(edges)
        p = 1  # Assume single connected component
        
        return max(1, e - n + 2 * p)
    
    def _detect_obfuscation(self, blocks: Dict[int, BasicBlock],
                            edges: List[Edge], loops: List[Loop]) -> Tuple[bool, List[str]]:
        """Detect potential code obfuscation."""
        indicators = []
        
        # High complexity
        complexity = self._calculate_complexity(blocks, edges)
        if complexity > 50:
            indicators.append(f"High cyclomatic complexity: {complexity}")
        
        # Many small blocks
        avg_size = sum(b.instruction_count for b in blocks.values()) / max(len(blocks), 1)
        if len(blocks) > 20 and avg_size < 3:
            indicators.append(f"Many small blocks (avg {avg_size:.1f} insns) - possible opaque predicates")
        
        # Unusual control flow patterns
        blocks_with_many_preds = [b for b in blocks.values() if len(b.predecessors) > 5]
        if blocks_with_many_preds:
            indicators.append(f"{len(blocks_with_many_preds)} blocks with >5 predecessors - flattened CFG?")
        
        # Dead code (unreachable blocks)
        reachable = self._find_reachable(blocks)
        unreachable = set(blocks.keys()) - reachable
        if unreachable:
            indicators.append(f"{len(unreachable)} unreachable blocks - dead code or obfuscation")
        
        # Nested loops
        for loop in loops:
            inner_loops = [l for l in loops if l.header != loop.header and l.header in loop.body]
            if len(inner_loops) > 2:
                indicators.append("Deeply nested loops detected")
                break
        
        return len(indicators) >= 2, indicators
    
    def _find_reachable(self, blocks: Dict[int, BasicBlock]) -> Set[int]:
        """Find all reachable blocks from entry points."""
        reachable = set()
        
        # Find entry points
        entries = [addr for addr, b in blocks.items() if b.is_entry or not b.predecessors]
        
        worklist = list(entries)
        while worklist:
            addr = worklist.pop()
            if addr in reachable:
                continue
            reachable.add(addr)
            
            if addr in blocks:
                for succ in blocks[addr].successors:
                    if succ not in reachable:
                        worklist.append(succ)
        
        return reachable
    
    def _is_conditional_jump(self, insn) -> bool:
        """Check if instruction is a conditional jump."""
        mnemonic = insn.mnemonic.lower()
        conditional = ['je', 'jne', 'jz', 'jnz', 'jg', 'jge', 'jl', 'jle',
                      'ja', 'jae', 'jb', 'jbe', 'jo', 'jno', 'js', 'jns',
                      'jp', 'jnp', 'jcxz', 'jecxz', 'jrcxz']
        return mnemonic in conditional
    
    def _parse_address(self, op_str: str) -> Optional[int]:
        """Parse address from operand string."""
        op_str = op_str.strip()
        try:
            if op_str.startswith('0x'):
                return int(op_str, 16)
            elif op_str.isdigit():
                return int(op_str)
        except:
            pass
        return None


def analyze_function(code: bytes, base_address: int = 0, 
                     arch: str = 'x64') -> CFGAnalysisResult:
    """Convenience function to analyze a function."""
    analyzer = CFGAnalyzer(arch=arch)
    return analyzer.analyze(code, base_address)


