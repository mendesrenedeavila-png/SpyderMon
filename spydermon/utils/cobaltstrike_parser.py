"""
Cobalt Strike Beacon Config Parser - Extract configuration from CS beacons
Identifies C2 servers, watermarks, and other beacon settings
"""

import struct
import re
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass


@dataclass
class BeaconConfig:
    """Extracted beacon configuration."""
    watermark: int = 0
    c2_servers: List[str] = None
    user_agent: str = ""
    spawn_to: str = ""
    kill_date: str = ""
    jitter: int = 0
    sleep_time: int = 0
    pipe_name: str = ""
    dns_idle: str = ""
    license_id: int = 0
    http_get_uri: str = ""
    http_post_uri: str = ""
    raw_config: bytes = None
    
    def __post_init__(self):
        if self.c2_servers is None:
            self.c2_servers = []


class CobaltStrikeParser:
    """
    Parse Cobalt Strike beacon configurations.
    
    Identifies CS beacons and extracts:
    - C2 server addresses
    - Watermark (license ID)
    - HTTP headers and URIs
    - Sleep/jitter settings
    - Named pipes
    """
    
    # XOR keys commonly used by CS
    XOR_KEYS = [0x69, 0x2e, 0x00]
    
    # Config option IDs
    CONFIG_OPTIONS = {
        1: "beacon_type",
        2: "port",
        3: "sleep_time",
        4: "max_get_size",
        5: "jitter",
        6: "max_dns",
        7: "public_key",
        8: "c2_server",
        9: "user_agent",
        10: "http_post_uri",
        11: "http_malleable_uri",
        12: "http_get_header",
        13: "http_post_header",
        14: "spawn_to_x86",
        15: "spawn_to_x64",
        19: "crypto_scheme",
        26: "http_get_verb",
        27: "http_post_verb",
        28: "http_port",
        29: "spawn_to_x86_path",
        30: "spawn_to_x64_path",
        31: "kill_date",
        35: "proxy_host",
        36: "proxy_username",
        37: "watermark",
        38: "stage_cleanup",
        39: "cfg_caution",
        40: "pipe_name",
        43: "dns_idle",
        44: "dns_sleep",
        50: "http_get_uri",
        54: "pipename_stager",
        56: "http_host_header"
    }
    
    # CS signatures
    SIGNATURES = [
        b'\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
        b'MZAR',  # Artifact kit
        b'MZ'  # PE
    ]
    
    def __init__(self):
        pass
    
    def scan_file(self, file_path: str) -> Optional[BeaconConfig]:
        """
        Scan file for Cobalt Strike beacon config.
        
        Args:
            file_path: Path to suspected beacon file
        
        Returns:
            BeaconConfig if found, None otherwise
        """
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            return self.parse_config(data)
        except Exception:
            return None
    
    def parse_config(self, data: bytes) -> Optional[BeaconConfig]:
        """
        Parse beacon configuration from raw data.
        
        Args:
            data: Raw binary data
        
        Returns:
            BeaconConfig if found
        """
        config = BeaconConfig()
        
        # Try each XOR key
        for xor_key in self.XOR_KEYS:
            decoded = self._xor_decode(data, xor_key)
            
            # Look for config structure
            result = self._extract_config(decoded)
            if result:
                config = result
                config.raw_config = decoded[:1024]
                break
        
        # If no XOR config, try direct extraction
        if not config.c2_servers:
            config = self._extract_strings(data)
        
        return config if config.c2_servers or config.watermark else None
    
    def _xor_decode(self, data: bytes, key: int) -> bytes:
        """XOR decode data with single byte key."""
        return bytes([b ^ key for b in data])
    
    def _extract_config(self, data: bytes) -> Optional[BeaconConfig]:
        """Extract structured config from decoded data."""
        config = BeaconConfig()
        
        # Search for config blob (starts with option type/length)
        for i in range(len(data) - 100):
            try:
                # Check for potential config header
                opt_type = struct.unpack('>H', data[i:i+2])[0]
                opt_len = struct.unpack('>H', data[i+2:i+4])[0]
                
                if opt_type in self.CONFIG_OPTIONS and 0 < opt_len < 1000:
                    # Try to parse config
                    parsed = self._parse_options(data[i:i+2048])
                    if parsed.c2_servers:
                        return parsed
            except:
                continue
        
        return None
    
    def _parse_options(self, data: bytes) -> BeaconConfig:
        """Parse config options from data."""
        config = BeaconConfig()
        offset = 0
        
        while offset < len(data) - 4:
            try:
                opt_type = struct.unpack('>H', data[offset:offset+2])[0]
                opt_len = struct.unpack('>H', data[offset+2:offset+4])[0]
                
                if opt_len == 0 or opt_len > 1000:
                    break
                
                opt_data = data[offset+4:offset+4+opt_len]
                
                if opt_type == 8:  # C2 server
                    c2 = opt_data.rstrip(b'\x00').decode('utf-8', errors='ignore')
                    if c2:
                        config.c2_servers.append(c2)
                elif opt_type == 9:  # User agent
                    config.user_agent = opt_data.rstrip(b'\x00').decode('utf-8', errors='ignore')
                elif opt_type == 3:  # Sleep time
                    if len(opt_data) >= 4:
                        config.sleep_time = struct.unpack('>I', opt_data[:4])[0]
                elif opt_type == 5:  # Jitter
                    if len(opt_data) >= 2:
                        config.jitter = struct.unpack('>H', opt_data[:2])[0]
                elif opt_type == 37:  # Watermark
                    if len(opt_data) >= 4:
                        config.watermark = struct.unpack('>I', opt_data[:4])[0]
                elif opt_type == 40:  # Pipe name
                    config.pipe_name = opt_data.rstrip(b'\x00').decode('utf-8', errors='ignore')
                elif opt_type == 50:  # HTTP GET URI
                    config.http_get_uri = opt_data.rstrip(b'\x00').decode('utf-8', errors='ignore')
                
                offset += 4 + opt_len
            except:
                break
        
        return config
    
    def _extract_strings(self, data: bytes) -> BeaconConfig:
        """Extract potential C2/config from strings."""
        config = BeaconConfig()
        
        # Look for HTTP/HTTPS URLs
        url_pattern = rb'https?://[a-zA-Z0-9\.\-:]+(?:/[^\x00\s]*)?'
        urls = re.findall(url_pattern, data)
        for url in urls[:5]:
            try:
                config.c2_servers.append(url.decode('utf-8'))
            except:
                pass
        
        # Look for user agent strings
        ua_pattern = rb'Mozilla/[^\x00]+'
        ua_matches = re.findall(ua_pattern, data)
        if ua_matches:
            try:
                config.user_agent = ua_matches[0].decode('utf-8')[:200]
            except:
                pass
        
        # Look for pipe names
        pipe_pattern = rb'\\\\\.\\pipe\\[^\x00]+'
        pipe_matches = re.findall(pipe_pattern, data)
        if pipe_matches:
            try:
                config.pipe_name = pipe_matches[0].decode('utf-8')
            except:
                pass
        
        return config
    
    def is_beacon(self, data: bytes) -> bool:
        """Quick check if data might be a CS beacon."""
        # Check for known CS strings
        indicators = [
            b'%COMSPEC%',
            b'beacon',
            b'cobaltstrike',
            b'\\\\%s\\pipe\\',
            b'IEX'
        ]
        
        return any(ind.lower() in data.lower() for ind in indicators)


