"""
Malware Config Extractor - Extract C2, mutex, keys from known malware families
Provides parsers for common malware configurations
"""

from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import struct
import re
import json
from loguru import logger

try:
    import pefile
    HAS_PEFILE = True
except ImportError:
    HAS_PEFILE = False


class MalwareFamily(Enum):
    """Known malware families."""
    UNKNOWN = "Unknown"
    EMOTET = "Emotet"
    TRICKBOT = "TrickBot"
    QAKBOT = "QakBot"
    COBALT_STRIKE = "Cobalt Strike"
    METASPLOIT = "Metasploit"
    NJRAT = "njRAT"
    REMCOS = "Remcos"
    AGENT_TESLA = "Agent Tesla"
    ASYNCRAT = "AsyncRAT"
    REDLINE = "RedLine Stealer"
    RACCOON = "Raccoon Stealer"
    FORMBOOK = "FormBook"
    LOKIBOT = "LokiBot"
    DARKCOMET = "DarkComet"


@dataclass
class C2Server:
    """Command and Control server information."""
    address: str
    port: int = 0
    protocol: str = "tcp"
    encrypted: bool = False
    backup: bool = False
    
    def __str__(self):
        if self.port:
            return f"{self.protocol}://{self.address}:{self.port}"
        return f"{self.protocol}://{self.address}"
    
    def to_dict(self) -> dict:
        return {
            "address": self.address,
            "port": self.port,
            "protocol": self.protocol,
            "encrypted": self.encrypted,
            "is_backup": self.backup
        }


@dataclass
class MalwareConfig:
    """Extracted malware configuration."""
    family: MalwareFamily
    version: str = ""
    campaign_id: str = ""
    c2_servers: List[C2Server] = field(default_factory=list)
    mutex: str = ""
    encryption_key: bytes = b""
    rc4_key: bytes = b""
    xor_key: bytes = b""
    install_path: str = ""
    registry_key: str = ""
    user_agent: str = ""
    botnet_id: str = ""
    build_id: str = ""
    raw_config: bytes = b""
    additional_data: Dict[str, Any] = field(default_factory=dict)
    confidence: float = 0.0
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    @property
    def c2_count(self) -> int:
        return len(self.c2_servers)
    
    def to_dict(self) -> dict:
        return {
            "family": self.family.value,
            "version": self.version,
            "campaign_id": self.campaign_id,
            "c2_servers": [c2.to_dict() for c2 in self.c2_servers],
            "mutex": self.mutex,
            "encryption_key": self.encryption_key.hex() if self.encryption_key else "",
            "install_path": self.install_path,
            "registry_key": self.registry_key,
            "user_agent": self.user_agent,
            "botnet_id": self.botnet_id,
            "confidence": self.confidence,
            "additional": self.additional_data
        }
    
    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)


@dataclass
class ExtractionResult:
    """Result of config extraction."""
    success: bool
    configs: List[MalwareConfig]
    family_detected: Optional[MalwareFamily]
    raw_strings: List[str]
    iocs: List[str]  # Indicators of Compromise
    error_message: str = ""
    
    def to_dict(self) -> dict:
        return {
            "success": self.success,
            "family": self.family_detected.value if self.family_detected else None,
            "configs_found": len(self.configs),
            "iocs": self.iocs,
            "error": self.error_message
        }


class ConfigExtractor:
    """
    Extract configuration from malware samples.
    
    Supports multiple malware families with specific parsers.
    Also provides generic extraction for unknown samples.
    
    Usage:
        extractor = ConfigExtractor()
        result = extractor.extract("malware.exe")
        
        for config in result.configs:
            print(f"Family: {config.family.value}")
            for c2 in config.c2_servers:
                print(f"  C2: {c2}")
    """
    
    def __init__(self):
        # Register family-specific parsers
        self._parsers: Dict[MalwareFamily, Callable] = {
            MalwareFamily.COBALT_STRIKE: self._parse_cobalt_strike,
            MalwareFamily.METASPLOIT: self._parse_metasploit,
            MalwareFamily.NJRAT: self._parse_njrat,
            MalwareFamily.REMCOS: self._parse_remcos,
            MalwareFamily.ASYNCRAT: self._parse_asyncrat,
            MalwareFamily.AGENT_TESLA: self._parse_agent_tesla,
        }
        
        # Custom parsers
        self._custom_parsers: List[Callable] = []
    
    def add_parser(self, parser: Callable):
        """Add custom parser function."""
        self._custom_parsers.append(parser)
    
    def extract(self, file_path: str) -> ExtractionResult:
        """
        Extract configuration from a malware sample.
        
        Args:
            file_path: Path to the malware file
            
        Returns:
            ExtractionResult with found configurations
        """
        configs = []
        raw_strings = []
        iocs = []
        family_detected = None
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Extract strings for analysis
            raw_strings = self._extract_strings(data)
            
            # Detect family
            family_detected = self._detect_family(data, raw_strings)
            
            # Try family-specific parser
            if family_detected and family_detected in self._parsers:
                config = self._parsers[family_detected](data, raw_strings)
                if config:
                    configs.append(config)
            
            # Try custom parsers
            for parser in self._custom_parsers:
                try:
                    config = parser(data, raw_strings)
                    if config:
                        configs.append(config)
                except:
                    pass
            
            # Generic extraction if no specific parser
            if not configs:
                config = self._generic_extract(data, raw_strings)
                if config:
                    configs.append(config)
            
            # Extract IOCs
            iocs = self._extract_iocs(raw_strings)
            
            return ExtractionResult(
                success=len(configs) > 0,
                configs=configs,
                family_detected=family_detected,
                raw_strings=raw_strings[:500],  # Limit
                iocs=iocs
            )
            
        except Exception as e:
            logger.error(f"Extraction error: {e}")
            return ExtractionResult(
                success=False,
                configs=[],
                family_detected=None,
                raw_strings=[],
                iocs=[],
                error_message=str(e)
            )
    
    def extract_from_bytes(self, data: bytes) -> ExtractionResult:
        """Extract from raw bytes."""
        raw_strings = self._extract_strings(data)
        family_detected = self._detect_family(data, raw_strings)
        configs = []
        
        if family_detected and family_detected in self._parsers:
            config = self._parsers[family_detected](data, raw_strings)
            if config:
                configs.append(config)
        
        if not configs:
            config = self._generic_extract(data, raw_strings)
            if config:
                configs.append(config)
        
        iocs = self._extract_iocs(raw_strings)
        
        return ExtractionResult(
            success=len(configs) > 0,
            configs=configs,
            family_detected=family_detected,
            raw_strings=raw_strings[:500],
            iocs=iocs
        )
    
    def _detect_family(self, data: bytes, strings: List[str]) -> Optional[MalwareFamily]:
        """Detect malware family from signatures."""
        
        # Cobalt Strike beacon indicators
        cs_indicators = [
            b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00',
            b'%s.stage.%d.',
            b'ReflectiveLoader',
        ]
        for ind in cs_indicators:
            if ind in data:
                return MalwareFamily.COBALT_STRIKE
        
        # Metasploit meterpreter
        if b'metsrv' in data or b'Meterpreter' in data:
            return MalwareFamily.METASPLOIT
        
        # njRAT
        if any('njrat' in s.lower() or 'im523' in s.lower() for s in strings):
            return MalwareFamily.NJRAT
        
        # Remcos
        if b'Remcos' in data or any('remcos' in s.lower() for s in strings):
            return MalwareFamily.REMCOS
        
        # AsyncRAT
        if b'AsyncClient' in data or b'AsyncRAT' in data:
            return MalwareFamily.ASYNCRAT
        
        # Agent Tesla
        if b'AgentTesla' in data or b'Agent Tesla' in data:
            return MalwareFamily.AGENT_TESLA
        
        # TrickBot
        if b'<moduleconfig>' in data or b'<srv>' in data:
            return MalwareFamily.TRICKBOT
        
        # Emotet
        if b'%s%s.dll' in data and b'%APPDATA%' in data:
            return MalwareFamily.EMOTET
        
        # QakBot
        if b'qbot' in data.lower() or b'pinkslipbot' in data.lower():
            return MalwareFamily.QAKBOT
        
        return None
    
    def _extract_strings(self, data: bytes, min_length: int = 6) -> List[str]:
        """Extract ASCII and Unicode strings."""
        strings = []
        
        # ASCII
        ascii_pattern = rb'[\x20-\x7e]{' + str(min_length).encode() + rb',}'
        for match in re.finditer(ascii_pattern, data):
            try:
                strings.append(match.group().decode('ascii'))
            except:
                pass
        
        # Unicode (UTF-16LE)
        i = 0
        while i < len(data) - 1:
            if data[i+1] == 0 and 32 <= data[i] < 127:
                chars = []
                start = i
                while i < len(data) - 1 and data[i+1] == 0 and 32 <= data[i] < 127:
                    chars.append(chr(data[i]))
                    i += 2
                if len(chars) >= min_length:
                    strings.append(''.join(chars))
            else:
                i += 1
        
        return list(set(strings))
    
    def _extract_iocs(self, strings: List[str]) -> List[str]:
        """Extract Indicators of Compromise from strings."""
        iocs = []
        
        # URLs
        url_pattern = re.compile(r'https?://[^\s<>"\']+', re.IGNORECASE)
        for s in strings:
            matches = url_pattern.findall(s)
            iocs.extend(matches)
        
        # IP addresses
        ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        for s in strings:
            matches = ip_pattern.findall(s)
            for ip in matches:
                # Filter private IPs
                if not ip.startswith(('127.', '10.', '192.168.', '0.')):
                    iocs.append(f"ip:{ip}")
        
        # Domains
        domain_pattern = re.compile(r'\b[a-zA-Z0-9][-a-zA-Z0-9]*\.[a-zA-Z]{2,}\b')
        suspicious_tlds = ['.ru', '.cn', '.top', '.xyz', '.tk', '.pw', '.cc', '.ws']
        for s in strings:
            matches = domain_pattern.findall(s)
            for domain in matches:
                if any(domain.lower().endswith(tld) for tld in suspicious_tlds):
                    iocs.append(f"domain:{domain}")
        
        # Email addresses
        email_pattern = re.compile(r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}')
        for s in strings:
            matches = email_pattern.findall(s)
            iocs.extend([f"email:{e}" for e in matches])
        
        # Bitcoin addresses
        btc_pattern = re.compile(r'\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b')
        for s in strings:
            matches = btc_pattern.findall(s)
            iocs.extend([f"btc:{b}" for b in matches])
        
        return list(set(iocs))
    
    def _generic_extract(self, data: bytes, strings: List[str]) -> Optional[MalwareConfig]:
        """Generic config extraction for unknown samples."""
        config = MalwareConfig(family=MalwareFamily.UNKNOWN)
        
        # Look for C2-like strings
        for s in strings:
            # IP:port pattern
            match = re.match(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)', s)
            if match:
                config.c2_servers.append(C2Server(
                    address=match.group(1),
                    port=int(match.group(2))
                ))
            
            # URL pattern
            if s.startswith('http://') or s.startswith('https://'):
                config.c2_servers.append(C2Server(
                    address=s,
                    protocol='https' if s.startswith('https') else 'http'
                ))
        
        # Look for mutex patterns
        mutex_patterns = ['Global\\', 'Local\\', 'mutex_', 'mtx_']
        for s in strings:
            for pattern in mutex_patterns:
                if s.startswith(pattern):
                    config.mutex = s
                    break
        
        # Look for registry keys
        for s in strings:
            if 'HKEY_' in s or 'CurrentVersion\\Run' in s:
                config.registry_key = s
                break
        
        # Look for user agent
        for s in strings:
            if 'Mozilla/' in s or 'User-Agent' in s:
                config.user_agent = s
                break
        
        if config.c2_servers or config.mutex or config.registry_key:
            config.confidence = 0.5
            return config
        
        return None
    
    # =========================================================================
    # FAMILY-SPECIFIC PARSERS
    # =========================================================================
    
    def _parse_cobalt_strike(self, data: bytes, strings: List[str]) -> Optional[MalwareConfig]:
        """Parse Cobalt Strike beacon configuration."""
        config = MalwareConfig(family=MalwareFamily.COBALT_STRIKE)
        
        # Look for beacon config block
        # CS config starts with 0x00 0x00 BEAC or similar markers
        
        # XOR key is often 0x69 or 0x2e
        for xor_key in [0x69, 0x2e, 0x00]:
            decoded = bytes([b ^ xor_key for b in data])
            
            # Look for C2 URL
            if b'http://' in decoded or b'https://' in decoded:
                urls = re.findall(rb'https?://[^\x00]+', decoded)
                for url in urls:
                    try:
                        url_str = url.decode('utf-8', errors='ignore')
                        config.c2_servers.append(C2Server(
                            address=url_str,
                            protocol='https' if url_str.startswith('https') else 'http'
                        ))
                    except:
                        pass
                
                if config.c2_servers:
                    config.xor_key = bytes([xor_key])
                    break
        
        # Extract user agent
        for s in strings:
            if 'Mozilla/' in s:
                config.user_agent = s
                break
        
        # Look for watermark (license ID)
        if len(data) > 100:
            # Watermark is usually at offset 0x10 in config
            try:
                # Try to find config block
                for i in range(len(data) - 4):
                    if data[i:i+2] == b'\x00\x01':
                        watermark = struct.unpack('<I', data[i+4:i+8])[0] if i+8 <= len(data) else 0
                        if 100000 < watermark < 999999999:
                            config.build_id = str(watermark)
                            break
            except:
                pass
        
        if config.c2_servers:
            config.confidence = 0.8
            return config
        return None
    
    def _parse_metasploit(self, data: bytes, strings: List[str]) -> Optional[MalwareConfig]:
        """Parse Metasploit meterpreter configuration."""
        config = MalwareConfig(family=MalwareFamily.METASPLOIT)
        
        # Look for LHOST/LPORT in strings
        for i, s in enumerate(strings):
            if 'LHOST' in s or 'RHOST' in s:
                # Next string might be the IP
                if i + 1 < len(strings):
                    ip_match = re.match(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})', strings[i+1])
                    if ip_match:
                        config.c2_servers.append(C2Server(address=ip_match.group(1)))
        
        # Look for IP:port patterns
        for s in strings:
            match = re.match(r'(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d+)', s)
            if match:
                config.c2_servers.append(C2Server(
                    address=match.group(1),
                    port=int(match.group(2))
                ))
        
        if config.c2_servers:
            config.confidence = 0.7
            return config
        return None
    
    def _parse_njrat(self, data: bytes, strings: List[str]) -> Optional[MalwareConfig]:
        """Parse njRAT configuration."""
        config = MalwareConfig(family=MalwareFamily.NJRAT)
        
        # njRAT config is usually in resources or at specific offsets
        # Look for pipe-separated config: host|port|mutex|version
        
        for s in strings:
            parts = s.split('|')
            if len(parts) >= 3:
                # Check if first part is IP/domain
                if re.match(r'[\w.-]+\.\w+', parts[0]) or re.match(r'\d+\.\d+\.\d+\.\d+', parts[0]):
                    try:
                        config.c2_servers.append(C2Server(
                            address=parts[0],
                            port=int(parts[1]) if parts[1].isdigit() else 0
                        ))
                        if len(parts) > 2:
                            config.mutex = parts[2]
                        if len(parts) > 3:
                            config.version = parts[3]
                        break
                    except:
                        pass
        
        if config.c2_servers:
            config.confidence = 0.75
            return config
        return None
    
    def _parse_remcos(self, data: bytes, strings: List[str]) -> Optional[MalwareConfig]:
        """Parse Remcos RAT configuration."""
        config = MalwareConfig(family=MalwareFamily.REMCOS)
        
        # Remcos stores config in RCDATA resource, RC4 encrypted
        # Look for known patterns
        
        for s in strings:
            # Remcos C2 format: host:port:password
            if ':' in s and not s.startswith('http'):
                parts = s.split(':')
                if len(parts) >= 2:
                    if re.match(r'[\w.-]+', parts[0]) and parts[1].isdigit():
                        config.c2_servers.append(C2Server(
                            address=parts[0],
                            port=int(parts[1])
                        ))
        
        # Look for mutex
        for s in strings:
            if 'Remcos' in s or 'remcos' in s:
                if 'mutex' in s.lower():
                    config.mutex = s
        
        if config.c2_servers:
            config.confidence = 0.7
            return config
        return None
    
    def _parse_asyncrat(self, data: bytes, strings: List[str]) -> Optional[MalwareConfig]:
        """Parse AsyncRAT configuration."""
        config = MalwareConfig(family=MalwareFamily.ASYNCRAT)
        
        # AsyncRAT config is usually Base64 encoded
        import base64
        
        for s in strings:
            # Look for Base64 that might decode to config
            if len(s) > 20 and re.match(r'^[A-Za-z0-9+/=]+$', s):
                try:
                    decoded = base64.b64decode(s).decode('utf-8', errors='ignore')
                    # Check for IP:port
                    match = re.search(r'(\d+\.\d+\.\d+\.\d+):(\d+)', decoded)
                    if match:
                        config.c2_servers.append(C2Server(
                            address=match.group(1),
                            port=int(match.group(2))
                        ))
                except:
                    pass
        
        # Look for mutex pattern
        for s in strings:
            if 'AsyncMutex' in s or 'Async_' in s:
                config.mutex = s
        
        if config.c2_servers:
            config.confidence = 0.7
            return config
        return None
    
    def _parse_agent_tesla(self, data: bytes, strings: List[str]) -> Optional[MalwareConfig]:
        """Parse Agent Tesla configuration."""
        config = MalwareConfig(family=MalwareFamily.AGENT_TESLA)
        
        # Agent Tesla exfiltrates via SMTP, FTP, or Telegram
        
        # Look for SMTP config
        for s in strings:
            if 'smtp.' in s.lower():
                config.c2_servers.append(C2Server(
                    address=s,
                    protocol='smtp'
                ))
            elif 'ftp.' in s.lower():
                config.c2_servers.append(C2Server(
                    address=s,
                    protocol='ftp'
                ))
            elif 'api.telegram.org' in s:
                config.c2_servers.append(C2Server(
                    address=s,
                    protocol='telegram'
                ))
        
        # Look for email addresses (exfil destination)
        for s in strings:
            if '@' in s and '.' in s:
                config.additional_data['exfil_email'] = s
        
        if config.c2_servers:
            config.confidence = 0.7
            return config
        return None


def extract_config(file_path: str) -> ExtractionResult:
    """Convenience function to extract config."""
    return ConfigExtractor().extract(file_path)


