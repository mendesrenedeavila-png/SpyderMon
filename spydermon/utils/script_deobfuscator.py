"""
Script Deobfuscator - Deobfuscate JavaScript, VBScript, and PowerShell
Helps analyze malicious droppers and downloaders
"""

import re
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass


@dataclass
class DeobfuscationResult:
    """Result of deobfuscation."""
    original: str
    deobfuscated: str
    technique: str
    iocs_found: List[str]
    
    
class ScriptDeobfuscator:
    """
    Deobfuscate common script obfuscation techniques.
    
    Supports:
    - JavaScript: String encoding, eval obfuscation
    - VBScript: Chr() encoding, Execute obfuscation
    - PowerShell: Base64, compression, -enc
    """
    
    def __init__(self):
        pass
    
    def deobfuscate(self, script: str, script_type: str = "auto") -> DeobfuscationResult:
        """
        Deobfuscate a malicious script.
        
        Args:
            script: The obfuscated script
            script_type: "javascript", "vbscript", "powershell", or "auto"
        
        Returns:
            DeobfuscationResult with extracted IOCs
        """
        if script_type == "auto":
            script_type = self._detect_type(script)
        
        if script_type == "javascript":
            return self._deobfuscate_js(script)
        elif script_type == "vbscript":
            return self._deobfuscate_vbs(script)
        elif script_type == "powershell":
            return self._deobfuscate_ps(script)
        else:
            return DeobfuscationResult(
                original=script,
                deobfuscated=script,
                technique="unknown",
                iocs_found=self._extract_iocs(script)
            )
    
    def _detect_type(self, script: str) -> str:
        """Auto-detect script type."""
        lower = script.lower()
        
        if 'function' in lower and ('var ' in lower or 'let ' in lower):
            return "javascript"
        elif 'sub ' in lower or 'wscript' in lower or 'chr(' in lower:
            return "vbscript"
        elif '-enc' in lower or 'powershell' in lower or '$' in script:
            return "powershell"
        elif 'eval(' in lower or 'unescape(' in lower:
            return "javascript"
        
        return "unknown"
    
    def _deobfuscate_js(self, script: str) -> DeobfuscationResult:
        """Deobfuscate JavaScript."""
        result = script
        technique = []
        
        # Decode hex escapes: \x41 -> A
        hex_pattern = r'\\x([0-9a-fA-F]{2})'
        if re.search(hex_pattern, result):
            technique.append("hex_escape")
            result = re.sub(hex_pattern, lambda m: chr(int(m.group(1), 16)), result)
        
        # Decode unicode escapes: \u0041 -> A
        unicode_pattern = r'\\u([0-9a-fA-F]{4})'
        if re.search(unicode_pattern, result):
            technique.append("unicode_escape")
            result = re.sub(unicode_pattern, lambda m: chr(int(m.group(1), 16)), result)
        
        # String concatenation: "a"+"b" -> "ab"
        concat_pattern = r'"([^"]*)"[\s]*\+[\s]*"([^"]*)"'
        while re.search(concat_pattern, result):
            technique.append("string_concat")
            result = re.sub(concat_pattern, r'"\1\2"', result)
        
        # String.fromCharCode(65,66) -> AB
        charcode_pattern = r'String\.fromCharCode\(([0-9,\s]+)\)'
        for match in re.finditer(charcode_pattern, result, re.IGNORECASE):
            codes = [int(c.strip()) for c in match.group(1).split(',') if c.strip()]
            decoded = ''.join(chr(c) for c in codes if 0 < c < 65536)
            result = result.replace(match.group(0), f'"{decoded}"')
            technique.append("fromCharCode")
        
        # parseInt combined decoding
        parseint_pattern = r'parseInt\("([0-9a-fA-F]+)",\s*16\)'
        for match in re.finditer(parseint_pattern, result):
            decoded = chr(int(match.group(1), 16))
            result = result.replace(match.group(0), f'"{decoded}"')
            technique.append("parseInt_hex")
        
        # Decode base64 strings
        b64_pattern = r'atob\(["\']([A-Za-z0-9+/=]+)["\']\)'
        for match in re.finditer(b64_pattern, result):
            try:
                import base64
                decoded = base64.b64decode(match.group(1)).decode('utf-8', errors='ignore')
                result = result.replace(match.group(0), f'"{decoded}"')
                technique.append("base64")
            except:
                pass
        
        return DeobfuscationResult(
            original=script,
            deobfuscated=result,
            technique=", ".join(set(technique)) if technique else "none",
            iocs_found=self._extract_iocs(result)
        )
    
    def _deobfuscate_vbs(self, script: str) -> DeobfuscationResult:
        """Deobfuscate VBScript."""
        result = script
        technique = []
        
        # Chr(65) -> A
        chr_pattern = r'Chr\((\d+)\)'
        for match in re.finditer(chr_pattern, result, re.IGNORECASE):
            char_code = int(match.group(1))
            if 0 < char_code < 65536:
                result = result.replace(match.group(0), f'"{chr(char_code)}"')
                technique.append("chr")
        
        # ChrW(65) -> A
        chrw_pattern = r'ChrW\((\d+)\)'
        for match in re.finditer(chrw_pattern, result, re.IGNORECASE):
            char_code = int(match.group(1))
            if 0 < char_code < 65536:
                result = result.replace(match.group(0), f'"{chr(char_code)}"')
                technique.append("chrw")
        
        # String concatenation: "a" & "b" -> "ab"
        concat_pattern = r'"([^"]*)"[\s]*&[\s]*"([^"]*)"'
        while re.search(concat_pattern, result):
            technique.append("string_concat")
            result = re.sub(concat_pattern, r'"\1\2"', result)
        
        # Asc("A") -> 65
        asc_pattern = r'Asc\("(.)"\)'
        for match in re.finditer(asc_pattern, result):
            result = result.replace(match.group(0), str(ord(match.group(1))))
            technique.append("asc")
        
        return DeobfuscationResult(
            original=script,
            deobfuscated=result,
            technique=", ".join(set(technique)) if technique else "none",
            iocs_found=self._extract_iocs(result)
        )
    
    def _deobfuscate_ps(self, script: str) -> DeobfuscationResult:
        """Deobfuscate PowerShell."""
        result = script
        technique = []
        
        # Decode -EncodedCommand / -enc base64
        enc_pattern = r'-(?:enc|encodedcommand)\s+([A-Za-z0-9+/=]+)'
        for match in re.finditer(enc_pattern, result, re.IGNORECASE):
            try:
                import base64
                decoded = base64.b64decode(match.group(1))
                # PowerShell uses UTF-16LE
                decoded_str = decoded.decode('utf-16-le', errors='ignore')
                result = result.replace(match.group(0), decoded_str)
                technique.append("base64_encoded")
            except:
                pass
        
        # [char]65 -> A
        char_pattern = r'\[char\](\d+)'
        for match in re.finditer(char_pattern, result, re.IGNORECASE):
            char_code = int(match.group(1))
            if 0 < char_code < 65536:
                result = result.replace(match.group(0), f'"{chr(char_code)}"')
                technique.append("char_cast")
        
        # [Convert]::ToChar(65) -> A
        tochar_pattern = r'\[Convert\]::ToChar\((\d+)\)'
        for match in re.finditer(tochar_pattern, result, re.IGNORECASE):
            char_code = int(match.group(1))
            if 0 < char_code < 65536:
                result = result.replace(match.group(0), f'"{chr(char_code)}"')
                technique.append("convert_tochar")
        
        # String join: -join('a','b')
        join_pattern = r"-join\s*\((['\"][^'\"]+['\"],?\s*)+\)"
        # Simplified handling
        
        # FromBase64String
        b64_pattern = r'\[System\.Convert\]::FromBase64String\(["\']([A-Za-z0-9+/=]+)["\']\)'
        for match in re.finditer(b64_pattern, result, re.IGNORECASE):
            try:
                import base64
                decoded = base64.b64decode(match.group(1)).decode('utf-8', errors='ignore')
                result = result.replace(match.group(0), f'"{decoded}"')
                technique.append("base64")
            except:
                pass
        
        # Decompress GZIP (just flag it, too complex to actually decode)
        if 'io.compression.gzipstream' in result.lower():
            technique.append("gzip_compressed")
        
        if 'io.compression.deflatestream' in result.lower():
            technique.append("deflate_compressed")
        
        return DeobfuscationResult(
            original=script,
            deobfuscated=result,
            technique=", ".join(set(technique)) if technique else "none",
            iocs_found=self._extract_iocs(result)
        )
    
    def _extract_iocs(self, text: str) -> List[str]:
        """Extract IOCs from deobfuscated text."""
        iocs = []
        
        # URLs
        url_pattern = r'https?://[^\s<>"\')\]]+' 
        iocs.extend(re.findall(url_pattern, text, re.IGNORECASE))
        
        # IP addresses
        ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        ips = re.findall(ip_pattern, text)
        for ip in ips:
            if ip not in ('0.0.0.0', '127.0.0.1', '255.255.255.255'):
                iocs.append(f"IP: {ip}")
        
        # File paths
        path_pattern = r'[a-zA-Z]:\\[^\s<>"\']+\.\w+'
        paths = re.findall(path_pattern, text)
        iocs.extend([f"Path: {p}" for p in paths[:5]])
        
        # Registry keys
        reg_pattern = r'HKLM|HKCU|HKEY_[A-Z_]+'
        regs = re.findall(reg_pattern, text, re.IGNORECASE)
        if regs:
            iocs.append(f"Registry: {', '.join(set(regs))}")
        
        return list(set(iocs))[:20]  # Limit IOCs


