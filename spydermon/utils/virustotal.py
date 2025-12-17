"""
VirusTotal Integration - Check file hashes against VirusTotal database
Requires API key from https://www.virustotal.com/
"""

import hashlib
import json
import urllib.request
import urllib.error
from typing import Dict, Optional, List
from dataclasses import dataclass, field
from datetime import datetime
from loguru import logger


@dataclass
class VTDetection:
    """Single antivirus detection result."""
    engine: str
    detected: bool
    result: str = ""
    version: str = ""
    update: str = ""


@dataclass
class VTResult:
    """VirusTotal scan result."""
    sha256: str
    scan_date: Optional[datetime] = None
    positives: int = 0
    total: int = 0
    permalink: str = ""
    detections: List[VTDetection] = field(default_factory=list)
    
    @property
    def detection_rate(self) -> float:
        return (self.positives / self.total * 100) if self.total > 0 else 0.0
    
    @property
    def is_malicious(self) -> bool:
        return self.positives >= 3
    
    @property
    def is_suspicious(self) -> bool:
        return 0 < self.positives < 3


class VirusTotalClient:
    """
    VirusTotal API client for hash lookups.
    
    Usage:
        client = VirusTotalClient("YOUR_API_KEY")
        result = client.check_file("/path/to/file.exe")
        
        # Or check by hash directly
        result = client.check_hash("sha256hash...")
    """
    
    API_URL = "https://www.virustotal.com/vtapi/v2"
    
    def __init__(self, api_key: str = ""):
        self._api_key = api_key
        self._cache: Dict[str, VTResult] = {}
    
    @property
    def has_api_key(self) -> bool:
        return bool(self._api_key)
    
    def set_api_key(self, key: str):
        """Set the API key."""
        self._api_key = key
    
    def check_file(self, file_path: str) -> Optional[VTResult]:
        """Check a file against VirusTotal by computing its hash."""
        try:
            sha256 = self._compute_sha256(file_path)
            return self.check_hash(sha256)
        except Exception as e:
            logger.error(f"Error checking file: {e}")
            return None
    
    def check_hash(self, file_hash: str) -> Optional[VTResult]:
        """Check a hash against VirusTotal."""
        if not self._api_key:
            logger.warning("VirusTotal API key not set")
            return None
        
        # Check cache
        if file_hash.lower() in self._cache:
            return self._cache[file_hash.lower()]
        
        try:
            url = f"{self.API_URL}/file/report"
            params = {
                "apikey": self._api_key,
                "resource": file_hash
            }
            
            data = urllib.parse.urlencode(params).encode()
            req = urllib.request.Request(url, data=data, method='POST')
            
            with urllib.request.urlopen(req, timeout=30) as response:
                result = json.loads(response.read().decode())
            
            if result.get("response_code") == 1:
                vt_result = self._parse_result(result)
                self._cache[file_hash.lower()] = vt_result
                return vt_result
            else:
                logger.info(f"Hash not found in VirusTotal: {file_hash[:16]}...")
                return None
                
        except urllib.error.HTTPError as e:
            if e.code == 403:
                logger.error("VirusTotal API key is invalid or rate limited")
            else:
                logger.error(f"VirusTotal API error: {e}")
            return None
        except Exception as e:
            logger.error(f"Error querying VirusTotal: {e}")
            return None
    
    def _parse_result(self, data: dict) -> VTResult:
        """Parse VirusTotal API response."""
        result = VTResult(
            sha256=data.get("sha256", ""),
            positives=data.get("positives", 0),
            total=data.get("total", 0),
            permalink=data.get("permalink", "")
        )
        
        # Parse scan date
        if "scan_date" in data:
            try:
                result.scan_date = datetime.strptime(data["scan_date"], "%Y-%m-%d %H:%M:%S")
            except:
                pass
        
        # Parse individual detections
        scans = data.get("scans", {})
        for engine, scan_data in scans.items():
            detection = VTDetection(
                engine=engine,
                detected=scan_data.get("detected", False),
                result=scan_data.get("result", "") or "",
                version=scan_data.get("version", "") or "",
                update=scan_data.get("update", "") or ""
            )
            result.detections.append(detection)
        
        # Sort by detection (detected first)
        result.detections.sort(key=lambda d: (not d.detected, d.engine))
        
        return result
    
    def _compute_sha256(self, file_path: str) -> str:
        """Compute SHA256 hash of a file."""
        sha256 = hashlib.sha256()
        with open(file_path, 'rb') as f:
            for chunk in iter(lambda: f.read(8192), b''):
                sha256.update(chunk)
        return sha256.hexdigest()
    
    def get_detection_summary(self, result: VTResult) -> Dict[str, List[str]]:
        """Get summary of detections by malware type."""
        summary: Dict[str, List[str]] = {}
        
        for det in result.detections:
            if det.detected and det.result:
                # Extract malware family/type
                parts = det.result.split('.')
                family = parts[0] if parts else "Unknown"
                
                if family not in summary:
                    summary[family] = []
                summary[family].append(det.engine)
        
        return summary


