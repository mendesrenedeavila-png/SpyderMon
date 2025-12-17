# Changelog

All notable changes to SpyderMon will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-12-17

### 🎉 Initial Release

#### Added
- **Core Features**
  - Real-time process monitoring (CPU, Memory, Threads, I/O)
  - Network connection tracking with service detection
  - File access monitoring with categorization
  - Memory string extraction with pattern detection
  - Event timeline with chronological view

- **PE Analysis**
  - Complete PE header analysis
  - Security feature detection (ASLR, DEP, CFG, Authenticode)
  - Import/Export analysis with suspicious API detection
  - Section analysis with entropy calculation
  - Resource extraction
  - TLS callback detection
  - Overlay analysis

- **Reverse Engineering Tools**
  - Packer detection (UPX, Themida, VMProtect, etc.)
  - Anti-analysis technique detection (Anti-debug, Anti-VM, Anti-sandbox)
  - Disassembler with x86/x64 support
  - String decoder (Base64, XOR, RC4, etc.)
  - MITRE ATT&CK mapping

- **Integrations**
  - VirusTotal file reputation checking
  - YARA rule scanning
  - Windows Sandbox integration

- **Reporting**
  - PDF reports with executive summary
  - HTML interactive reports
  - JSON export for automation
  - YARA rule generation
  - CSV IOC export for SIEM

- **User Interface**
  - Modern dark theme
  - Dashboard with quick stats
  - Tabbed interface for all modules
  - Keyboard shortcuts
  - Comprehensive help system

#### Security
- No telemetry or data collection
- Local-only analysis
- Optional VirusTotal integration (hash-only)

---

## [Unreleased]

### Planned Features
- Linux/macOS support
- Plugin system for custom analyzers
- API hooking visualization
- Memory region editor
- Network traffic capture (pcap)
- Automated sandboxing with behavior reports
