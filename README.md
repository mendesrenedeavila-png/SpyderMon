# 🔍 SpyderMon

<div align="center">

<img src="https://img.shields.io/badge/version-1.0.0-blue.svg" alt="Version">
<img src="https://img.shields.io/badge/python-3.10+-blue.svg" alt="Python 3.10+">
<img src="https://img.shields.io/badge/platform-Windows-blue.svg" alt="Platform Windows">
<img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License MIT">
<img src="https://img.shields.io/badge/status-Beta-yellow.svg" alt="Status Beta">

### 🛡️ Advanced Process Monitor & Malware Analyzer for Windows

**SpyderMon** is a powerful toolkit for security researchers, malware analysts, and developers.  
Combining real-time process monitoring with static PE analysis and reverse engineering tools.

[⬇️ Download](#-installation) • [📖 Documentation](#-documentation) • [🎯 Use Cases](#-use-cases) • [🤝 Contributing](#-contributing)

</div>

---

## 🌟 Why SpyderMon?

| Traditional Tools | SpyderMon |
|-------------------|-----------|
| ❌ Separate tools for each task | ✅ **All-in-one** integrated suite |
| ❌ Complex command-line interfaces | ✅ **Modern GUI** with dark theme |
| ❌ Manual correlation of findings | ✅ **Unified Timeline** with event correlation |
| ❌ Basic text reports | ✅ **Professional reports** (PDF, HTML, JSON) |
| ❌ Limited threat intelligence | ✅ **VirusTotal & YARA** integration |

---

## ✨ Key Features

<table>
<tr>
<td width="50%">

### 🔬 Real-Time Monitoring
- **CPU, Memory, I/O** - Live performance graphs
- **Network Connections** - Service detection & geolocation
- **File Access** - Track all file operations
- **Event Timeline** - Chronological view of all events

</td>
<td width="50%">

### 🔍 Static Analysis
- **PE Analysis** - Headers, sections, imports/exports
- **Security Features** - ASLR, DEP, CFG, Authenticode
- **Hashes** - MD5, SHA256, ImpHash, Rich Header
- **Entropy Analysis** - Detect packed/encrypted code

</td>
</tr>
<tr>
<td width="50%">

### 🔧 Reverse Engineering
- **Packer Detection** - UPX, Themida, VMProtect, etc.
- **Anti-Analysis Detection** - Anti-debug, Anti-VM, Anti-sandbox
- **Disassembly** - x86/x64 with syntax highlighting
- **String Decoder** - Base64, XOR, RC4, and more

</td>
<td width="50%">

### 📊 Reporting & Integration
- **PDF Reports** - Professional with executive summary
- **HTML Reports** - Interactive web-viewable
- **YARA Rules** - Auto-generated detection rules
- **IOC Export** - CSV for SIEM integration

</td>
</tr>
</table>

---

## 📸 Screenshots

<div align="center">

| Overview Dashboard | PE Analysis |
|:------------------:|:-----------:|
| Real-time metrics and stats | Complete executable analysis |

| Network Monitor | Memory Strings |
|:---------------:|:--------------:|
| Active connections with service detection | Extract URLs, IPs, paths from memory |

</div>

---

## 🚀 Installation

### Option 1: Download Executable (Recommended)

1. Go to [Releases](https://github.com/your-username/spydermon/releases)
2. Download `SpyderMon-1.0.0-win64.exe`
3. Run the installer or portable executable

### Option 2: Install via pip

```bash
pip install spydermon
```

### Option 3: Install from Source

```bash
# Clone the repository
git clone https://github.com/your-username/spydermon.git
cd spydermon

# Create virtual environment (recommended)
python -m venv venv
venv\Scripts\activate

# Install in development mode
pip install -e ".[all]"

# Run the application
spydermon
```

### Requirements

- **OS:** Windows 10/11
- **Python:** 3.10 or higher
- **RAM:** 4GB+ recommended
- **Privileges:** Administrator (for some features)

---

## 🎮 Quick Start

### 1. Launch SpyderMon

```bash
spydermon
# or
python -m spydermon
```

### 2. Load a File

- Click **Browse...** or drag & drop an executable
- Supported: `.exe`, `.dll`, `.sys`

### 3. Analyze

- **Without Execution:** PE Analysis tab shows static analysis
- **With Execution:** Click **Start** to monitor in real-time

### 4. Generate Reports

- **File → Export PDF Report** for management
- **File → Export JSON** for automation
- **File → Export YARA Rule** for detection

---

## 📦 Modules

| Module | Description |
|--------|-------------|
| 🏠 **Overview** | Dashboard with consolidated statistics |
| 📋 **Logs** | Real-time stdout/stderr output |
| 📊 **Metrics** | CPU, memory, I/O graphs |
| 🌐 **Network** | Active connections and remote hosts |
| 📂 **Files** | Files accessed by the process |
| 🧠 **Memory** | Strings extracted from process memory |
| 🔍 **PE Analysis** | Complete executable analysis |
| 📅 **Timeline** | Chronological event view |
| 🔧 **Reverse Engineering** | Packer detection, disassembly, anti-analysis |
| 🛡️ **YARA** | YARA rule scanning |
| 🔍 **VirusTotal** | File reputation checking |
| 🖼️ **Windows** | Window/control monitor for automation |
| 🏖️ **Sandbox** | Windows Sandbox integration |

---

## 🎯 Use Cases

### 🦠 Malware Analysis
- Quick triage of suspicious files
- Behavioral analysis with network/file monitoring
- Unpacking detection and memory extraction
- Configuration extraction from known families

### 🔍 Threat Hunting
- Detect anti-analysis techniques (MITRE ATT&CK mapped)
- Hunt for suspicious network activity
- Extract IOCs from process memory

### 🚨 Incident Response
- Rapid initial assessment during incidents
- Evidence collection with hash documentation
- Timeline reconstruction

### 🔧 Reverse Engineering
- Static PE analysis without execution
- Disassembly with syntax highlighting
- API hashing detection and resolution

> 📖 See **[docs/USE_CASES.md](docs/USE_CASES.md)** for 27 detailed use cases

---

## 📖 Documentation

- **[User Manual (Portuguese)](docs/USER_MANUAL_PT.md)** - Complete user guide
- **[Use Cases](docs/USE_CASES.md)** - Practical scenarios and workflows
- **[API Reference](#)** - For automation and scripting

### Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Ctrl+O` | Open executable |
| `Ctrl+G` | Generate report |
| `Ctrl+F` | Global search |
| `F1` | Help |
| `F5` | Start process |
| `F6` | Stop process |

---

## 🔒 Security & Privacy

- **Local Analysis:** All analysis is performed locally
- **No Telemetry:** No data is collected or sent
- **VirusTotal:** Only file hashes are sent (optional, can be disabled)
- **API Keys:** Stored locally in `~/.spydermon/`

---

## 🛠️ Building from Source

### Build Executable

```bash
# Install build dependencies
pip install pyinstaller

# Build single executable
pyinstaller spydermon.spec

# Output: dist/SpyderMon.exe
```

### Build Installer

Requires [NSIS](https://nsis.sourceforge.io/):

```bash
build.bat
```

---

## 🤝 Contributing

Contributions are welcome! Please read our contributing guidelines first.

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

### Development Setup

```bash
git clone https://github.com/your-username/spydermon.git
cd spydermon
pip install -e ".[dev]"
```

---

## 📄 License

This project is licensed under the **MIT License** - see the [LICENSE](LICENSE) file for details.

---

## 🙏 Acknowledgments

Built with:
- [PyQt6](https://www.riverbankcomputing.com/software/pyqt/) - GUI framework
- [psutil](https://github.com/giampaolo/psutil) - Process utilities
- [pefile](https://github.com/erocarrera/pefile) - PE file parser
- [Capstone](https://www.capstone-engine.org/) - Disassembly framework
- [loguru](https://github.com/Delgan/loguru) - Logging

---

## 📬 Contact

- **Issues:** [GitHub Issues](https://github.com/your-username/spydermon/issues)
- **Discussions:** [GitHub Discussions](https://github.com/your-username/spydermon/discussions)

---

<div align="center">

**⭐ Star this repository if you find it useful!**

Made with ❤️ for the security research community

</div>
