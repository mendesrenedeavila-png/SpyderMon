"""
Disassembly Viewer Widget - Display x86/x64 disassembly with syntax highlighting
Part of Cage reverse engineering toolkit
"""

from typing import List, Optional
from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QHeaderView, QLineEdit, QPushButton, QComboBox, QLabel,
    QGroupBox, QTextEdit, QSplitter, QFileDialog, QMessageBox
)
from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QColor, QBrush
from loguru import logger

try:
    from spydermon.utils.disassembler import (
        Disassembler, DisassemblyResult, Instruction, InstructionType
    )
    HAS_DISASM = True
except ImportError:
    HAS_DISASM = False

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


# Syntax highlighting colors (dark theme)
COLORS = {
    InstructionType.CALL: QColor(0x4E, 0xC9, 0xB0),      # Cyan - calls
    InstructionType.JUMP: QColor(0xC5, 0x86, 0xC0),      # Purple - jumps
    InstructionType.CONDITIONAL_JUMP: QColor(0xC5, 0x86, 0xC0),
    InstructionType.RET: QColor(0xF1, 0x4C, 0x4C),       # Red - returns
    InstructionType.PUSH: QColor(0x56, 0x9C, 0xD6),      # Blue
    InstructionType.POP: QColor(0x56, 0x9C, 0xD6),
    InstructionType.MOV: QColor(0xDC, 0xDC, 0xAA),       # Yellow
    InstructionType.NOP: QColor(0x80, 0x80, 0x80),       # Gray
    InstructionType.SUSPICIOUS: QColor(0xFF, 0x80, 0x00), # Orange - suspicious
    InstructionType.NORMAL: QColor(0xD4, 0xD4, 0xD4),    # Light gray
}


class DisasmViewer(QWidget):
    """
    Disassembly viewer widget with syntax highlighting.
    
    Features:
    - x86/x64 disassembly display
    - Syntax highlighting by instruction type
    - Address navigation
    - Search functionality
    - Function identification
    - Suspicious pattern detection
    """
    
    instruction_selected = pyqtSignal(int)  # Emits address
    function_found = pyqtSignal(str, int)   # Emits name, address
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._disasm = Disassembler() if HAS_DISASM else None
        self._result: Optional[DisassemblyResult] = None
        self._current_file: str = ""
        self._setup_ui()
    
    def _setup_ui(self):
        layout = QVBoxLayout(self)
        layout.setContentsMargins(5, 5, 5, 5)
        
        # Toolbar
        toolbar = QHBoxLayout()
        
        # Architecture selector
        self.arch_combo = QComboBox()
        self.arch_combo.addItems(["x64", "x86"])
        self.arch_combo.currentTextChanged.connect(self._on_arch_changed)
        toolbar.addWidget(QLabel("Arch:"))
        toolbar.addWidget(self.arch_combo)
        
        toolbar.addSpacing(10)
        
        # Address input
        toolbar.addWidget(QLabel("Go to:"))
        self.addr_input = QLineEdit()
        self.addr_input.setPlaceholderText("0x00401000")
        self.addr_input.setMaximumWidth(120)
        self.addr_input.returnPressed.connect(self._goto_address)
        toolbar.addWidget(self.addr_input)
        
        go_btn = QPushButton("Go")
        go_btn.clicked.connect(self._goto_address)
        toolbar.addWidget(go_btn)
        
        toolbar.addSpacing(10)
        
        # Search
        toolbar.addWidget(QLabel("Search:"))
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("mnemonic or bytes...")
        self.search_input.setMaximumWidth(150)
        self.search_input.returnPressed.connect(self._search)
        toolbar.addWidget(self.search_input)
        
        search_btn = QPushButton("Find")
        search_btn.clicked.connect(self._search)
        toolbar.addWidget(search_btn)
        
        toolbar.addStretch()
        
        # Load file button
        load_btn = QPushButton("Load PE...")
        load_btn.clicked.connect(self._load_file)
        toolbar.addWidget(load_btn)
        
        layout.addLayout(toolbar)
        
        # Main splitter
        splitter = QSplitter(Qt.Orientation.Horizontal)
        
        # Disassembly table
        self.table = QTableWidget()
        self.table.setColumnCount(4)
        self.table.setHorizontalHeaderLabels(["Address", "Bytes", "Instruction", "Comment"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        self.table.setFont(QFont("Consolas", 10))
        self.table.setStyleSheet("""
            QTableWidget {
                background-color: #1e1e1e;
                color: #d4d4d4;
                gridline-color: #3c3c3c;
            }
            QTableWidget::item:selected {
                background-color: #264f78;
            }
            QHeaderView::section {
                background-color: #2d2d2d;
                color: #d4d4d4;
                border: 1px solid #3c3c3c;
                padding: 4px;
            }
        """)
        self.table.itemSelectionChanged.connect(self._on_selection_changed)
        splitter.addWidget(self.table)
        
        # Side panel
        side_panel = QWidget()
        side_layout = QVBoxLayout(side_panel)
        side_layout.setContentsMargins(5, 0, 0, 0)
        
        # Functions list
        func_group = QGroupBox("Functions")
        func_layout = QVBoxLayout(func_group)
        self.func_list = QTableWidget()
        self.func_list.setColumnCount(2)
        self.func_list.setHorizontalHeaderLabels(["Address", "Name"])
        self.func_list.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.func_list.setFont(QFont("Consolas", 9))
        self.func_list.itemDoubleClicked.connect(self._on_function_clicked)
        func_layout.addWidget(self.func_list)
        side_layout.addWidget(func_group)
        
        # Suspicious patterns
        suspicious_group = QGroupBox("Suspicious Patterns")
        suspicious_layout = QVBoxLayout(suspicious_group)
        self.suspicious_list = QTextEdit()
        self.suspicious_list.setReadOnly(True)
        self.suspicious_list.setFont(QFont("Consolas", 9))
        self.suspicious_list.setStyleSheet("""
            QTextEdit {
                background-color: #1e1e1e;
                color: #ff8000;
            }
        """)
        suspicious_layout.addWidget(self.suspicious_list)
        side_layout.addWidget(suspicious_group)
        
        # Strings found
        strings_group = QGroupBox("Strings")
        strings_layout = QVBoxLayout(strings_group)
        self.strings_list = QTextEdit()
        self.strings_list.setReadOnly(True)
        self.strings_list.setFont(QFont("Consolas", 9))
        strings_layout.addWidget(self.strings_list)
        side_layout.addWidget(strings_group)
        
        splitter.addWidget(side_panel)
        splitter.setSizes([700, 300])
        
        layout.addWidget(splitter)
        
        # Status bar
        self.status_label = QLabel("Ready")
        layout.addWidget(self.status_label)
    
    def _on_arch_changed(self, arch: str):
        """Handle architecture change."""
        if self._disasm:
            self._disasm.set_architecture(arch)
            if self._current_file:
                self._analyze_file(self._current_file)
    
    def _load_file(self):
        """Load PE file for disassembly."""
        file_path, _ = QFileDialog.getOpenFileName(
            self, "Open PE File", "",
            "Executables (*.exe *.dll *.sys);;All Files (*.*)"
        )
        if file_path:
            self._analyze_file(file_path)
    
    def _analyze_file(self, file_path: str):
        """Analyze PE file and display disassembly."""
        if not HAS_DISASM:
            QMessageBox.warning(self, "Error", "Capstone not installed.\nRun: pip install capstone")
            return
        
        if not HAS_PEFILE:
            QMessageBox.warning(self, "Error", "pefile not installed.\nRun: pip install pefile")
            return
        
        try:
            self.status_label.setText(f"Loading {file_path}...")
            self._current_file = file_path
            
            # Load PE
            pe = pefile.PE(file_path)
            
            # Get code section
            code_section = None
            for section in pe.sections:
                if section.Characteristics & 0x20000000:  # IMAGE_SCN_MEM_EXECUTE
                    code_section = section
                    break
            
            if not code_section:
                code_section = pe.sections[0]
            
            code = code_section.get_data()
            base = pe.OPTIONAL_HEADER.ImageBase + code_section.VirtualAddress
            
            # Disassemble
            self._result = self._disasm.disassemble(code, base)
            
            # Update UI
            self._populate_table()
            self._populate_functions()
            self._populate_suspicious()
            self._populate_strings()
            
            pe.close()
            
            self.status_label.setText(f"Loaded: {len(self._result.instructions)} instructions")
            
        except Exception as e:
            logger.error(f"Disassembly error: {e}")
            QMessageBox.critical(self, "Error", f"Failed to disassemble:\n{str(e)}")
            self.status_label.setText("Error")
    
    def disassemble_bytes(self, data: bytes, base_address: int = 0):
        """Disassemble raw bytes."""
        if not HAS_DISASM:
            return
        
        self._result = self._disasm.disassemble(data, base_address)
        self._populate_table()
        self._populate_functions()
        self._populate_suspicious()
        self._populate_strings()
        
        self.status_label.setText(f"Disassembled {len(self._result.instructions)} instructions")
    
    def _populate_table(self):
        """Populate disassembly table."""
        if not self._result:
            return
        
        self.table.setRowCount(len(self._result.instructions))
        
        for row, insn in enumerate(self._result.instructions):
            # Address
            addr_item = QTableWidgetItem(f"0x{insn.address:08X}")
            addr_item.setForeground(QBrush(QColor(0x9C, 0xDC, 0xFE)))
            self.table.setItem(row, 0, addr_item)
            
            # Bytes
            bytes_item = QTableWidgetItem(insn.bytes_hex)
            bytes_item.setForeground(QBrush(QColor(0x80, 0x80, 0x80)))
            self.table.setItem(row, 1, bytes_item)
            
            # Instruction with syntax highlighting
            insn_text = f"{insn.mnemonic:<8} {insn.op_str}"
            insn_item = QTableWidgetItem(insn_text)
            color = COLORS.get(insn.instruction_type, COLORS[InstructionType.NORMAL])
            insn_item.setForeground(QBrush(color))
            self.table.setItem(row, 2, insn_item)
            
            # Comment
            comment = ""
            if insn.target_address:
                comment = f"-> 0x{insn.target_address:08X}"
            if insn.instruction_type == InstructionType.SUSPICIOUS:
                comment += " [!] SUSPICIOUS"
            
            comment_item = QTableWidgetItem(comment)
            comment_item.setForeground(QBrush(QColor(0x60, 0x80, 0x60)))
            self.table.setItem(row, 3, comment_item)
    
    def _populate_functions(self):
        """Populate functions list."""
        if not self._result:
            return
        
        self.func_list.setRowCount(len(self._result.functions))
        
        for row, func in enumerate(self._result.functions):
            addr_item = QTableWidgetItem(f"0x{func.start_address:08X}")
            self.func_list.setItem(row, 0, addr_item)
            
            name_item = QTableWidgetItem(func.name)
            self.func_list.setItem(row, 1, name_item)
    
    def _populate_suspicious(self):
        """Populate suspicious patterns list."""
        if not self._result:
            return
        
        if self._result.suspicious_patterns:
            self.suspicious_list.setPlainText('\n'.join(self._result.suspicious_patterns))
        else:
            self.suspicious_list.setPlainText("No suspicious patterns found")
    
    def _populate_strings(self):
        """Populate strings list."""
        if not self._result:
            return
        
        lines = []
        for addr, s in self._result.strings_found[:100]:  # Limit to 100
            lines.append(f"0x{addr:08X}: {s}")
        
        if lines:
            self.strings_list.setPlainText('\n'.join(lines))
        else:
            self.strings_list.setPlainText("No strings found")
    
    def _goto_address(self):
        """Navigate to specified address."""
        addr_str = self.addr_input.text().strip()
        try:
            if addr_str.startswith("0x"):
                addr = int(addr_str, 16)
            else:
                addr = int(addr_str)
            
            # Find row with this address
            for row in range(self.table.rowCount()):
                item = self.table.item(row, 0)
                if item:
                    row_addr = int(item.text(), 16)
                    if row_addr >= addr:
                        self.table.selectRow(row)
                        self.table.scrollToItem(item)
                        break
                        
        except ValueError:
            self.status_label.setText("Invalid address format")
    
    def _search(self):
        """Search for instruction or bytes."""
        query = self.search_input.text().strip().lower()
        if not query:
            return
        
        for row in range(self.table.rowCount()):
            insn_item = self.table.item(row, 2)
            bytes_item = self.table.item(row, 1)
            
            if insn_item and bytes_item:
                if query in insn_item.text().lower() or query in bytes_item.text().lower():
                    self.table.selectRow(row)
                    self.table.scrollToItem(insn_item)
                    self.status_label.setText(f"Found at row {row}")
                    return
        
        self.status_label.setText("Not found")
    
    def _on_selection_changed(self):
        """Handle instruction selection."""
        rows = self.table.selectionModel().selectedRows()
        if rows:
            addr_item = self.table.item(rows[0].row(), 0)
            if addr_item:
                addr = int(addr_item.text(), 16)
                self.instruction_selected.emit(addr)
    
    def _on_function_clicked(self, item):
        """Handle function double-click."""
        row = item.row()
        addr_item = self.func_list.item(row, 0)
        if addr_item:
            self.addr_input.setText(addr_item.text())
            self._goto_address()


