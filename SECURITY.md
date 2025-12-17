# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 1.0.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability within SpyderMon, please send an email to security@example.com. All security vulnerabilities will be promptly addressed.

Please do **not** open a public GitHub issue for security vulnerabilities.

## Security Considerations

SpyderMon is designed to analyze potentially malicious software. Please consider:

1. **Run in isolated environment**: Use virtual machines or sandboxes when analyzing unknown samples
2. **Disable networking**: When analyzing malware, disable network access in the Sandbox settings
3. **No automatic execution**: SpyderMon does not automatically execute loaded files
4. **API key security**: VirusTotal API keys are stored locally in `~/.spydermon/`

## Design Principles

- All analysis is performed locally
- No telemetry or data collection
- Optional external services (VirusTotal) require explicit user action
- Hash-only queries to VirusTotal (file contents are never uploaded)
