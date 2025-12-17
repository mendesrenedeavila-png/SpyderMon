"""
String Decoder - Detect and decode obfuscated strings
Supports XOR, Base64, RC4, and custom encoding detection
"""

import base64
import binascii
import re
import struct
from typing import Dict, List, Optional, Tuple, Generator
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import threading
from loguru import logger


class EncodingType(Enum):
    """Types of string encoding/obfuscation."""
    PLAINTEXT = "Plaintext"
    BASE64 = "Base64"
    BASE32 = "Base32"
    HEX = "Hex"
    XOR_SINGLE = "XOR (Single Byte)"
    XOR_MULTI = "XOR (Multi-Byte)"
    XOR_ROLLING = "XOR (Rolling)"
    RC4 = "RC4"
    ROT13 = "ROT13"
    REVERSE = "Reversed"
    URL_ENCODED = "URL Encoded"
    UNICODE_ESCAPE = "Unicode Escape"
    CUSTOM = "Custom/Unknown"


@dataclass
class DecodedString:
    """A decoded string result."""
    original: bytes
    decoded: str
    encoding: EncodingType
    key: Optional[bytes] = None
    confidence: float = 0.0
    address: int = 0
    timestamp: datetime = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.now()
    
    def to_dict(self) -> dict:
        return {
            "original_hex": self.original.hex() if isinstance(self.original, bytes) else self.original,
            "decoded": self.decoded,
            "encoding": self.encoding.value,
            "key": self.key.hex() if self.key else None,
            "confidence": self.confidence,
            "address": hex(self.address) if self.address else None
        }


@dataclass
class XORAnalysis:
    """XOR analysis result."""
    key: bytes
    decoded: str
    score: float  # 0.0 to 1.0 - how likely this is correct
    printable_ratio: float
    
    def __str__(self):
        key_str = self.key.hex() if len(self.key) <= 16 else f"{self.key[:16].hex()}..."
        return f"Key: {key_str} | Score: {self.score:.2f} | Decoded: {self.decoded[:50]}"


class StringDecoder:
    """
    Decode obfuscated strings commonly found in malware.
    
    Supports:
    - Base64/Base32 decoding
    - XOR decoding (single, multi-byte, rolling)
    - RC4 decryption
    - Hex string conversion
    - URL decoding
    - ROT13
    - Brute-force XOR key detection
    
    Usage:
        decoder = StringDecoder()
        
        # Auto-detect encoding
        results = decoder.auto_decode(obfuscated_bytes)
        
        # Specific decoding
        decoded = decoder.xor_decode(data, key)
        
        # Brute-force XOR
        candidates = decoder.bruteforce_xor(data)
    """
    
    # Common XOR keys found in malware
    COMMON_XOR_KEYS = [
        b'\x00', b'\xff', b'\x55', b'\xaa', b'\x41',
        b'A', b'a', b'\x01', b'\x42', b'\x69',
        b'key', b'KEY', b'pass', b'PASS',
        b'\xde\xad\xbe\xef', b'\xca\xfe\xba\xbe',
    ]
    
    # Printable ASCII range
    PRINTABLE_MIN = 0x20
    PRINTABLE_MAX = 0x7E
    
    def __init__(self):
        self._results: List[DecodedString] = []
        self._lock = threading.Lock()
    
    # =========================================================================
    # AUTO-DETECTION
    # =========================================================================
    
    def auto_decode(self, data: bytes, try_all: bool = True) -> List[DecodedString]:
        """
        Automatically detect encoding and decode.
        
        Args:
            data: Obfuscated data
            try_all: Try all methods even if one succeeds
            
        Returns:
            List of possible decodings sorted by confidence
        """
        results = []
        
        # Try each decoding method
        decoders = [
            self._try_base64,
            self._try_base32,
            self._try_hex,
            self._try_url_decode,
            self._try_unicode_escape,
            self._try_rot13,
            self._try_reverse,
            self._try_xor_common_keys,
        ]
        
        for decoder in decoders:
            try:
                result = decoder(data)
                if result:
                    results.append(result)
                    if not try_all and result.confidence > 0.8:
                        break
            except Exception as e:
                logger.debug(f"Decode error: {e}")
        
        # Sort by confidence
        results.sort(key=lambda x: x.confidence, reverse=True)
        
        with self._lock:
            self._results.extend(results)
        
        return results
    
    def _try_base64(self, data: bytes) -> Optional[DecodedString]:
        """Try Base64 decoding."""
        try:
            # Check if it looks like Base64
            if isinstance(data, bytes):
                text = data.decode('ascii', errors='ignore')
            else:
                text = data
            
            # Remove whitespace
            text = re.sub(r'\s', '', text)
            
            # Check Base64 pattern
            if not re.match(r'^[A-Za-z0-9+/=]+$', text):
                return None
            
            # Must be valid length
            if len(text) < 4 or len(text) % 4 != 0:
                return None
            
            decoded = base64.b64decode(text)
            decoded_str = decoded.decode('utf-8', errors='ignore')
            
            # Check if result is meaningful
            printable_ratio = self._printable_ratio(decoded)
            if printable_ratio < 0.5:
                return None
            
            return DecodedString(
                original=data,
                decoded=decoded_str,
                encoding=EncodingType.BASE64,
                confidence=min(0.9, printable_ratio)
            )
        except:
            return None
    
    def _try_base32(self, data: bytes) -> Optional[DecodedString]:
        """Try Base32 decoding."""
        try:
            if isinstance(data, bytes):
                text = data.decode('ascii', errors='ignore')
            else:
                text = data
            
            text = re.sub(r'\s', '', text).upper()
            
            if not re.match(r'^[A-Z2-7=]+$', text):
                return None
            
            decoded = base64.b32decode(text)
            decoded_str = decoded.decode('utf-8', errors='ignore')
            
            printable_ratio = self._printable_ratio(decoded)
            if printable_ratio < 0.5:
                return None
            
            return DecodedString(
                original=data,
                decoded=decoded_str,
                encoding=EncodingType.BASE32,
                confidence=min(0.85, printable_ratio)
            )
        except:
            return None
    
    def _try_hex(self, data: bytes) -> Optional[DecodedString]:
        """Try hex string decoding."""
        try:
            if isinstance(data, bytes):
                text = data.decode('ascii', errors='ignore')
            else:
                text = data
            
            # Remove common prefixes and whitespace
            text = re.sub(r'[\s0x\\x]', '', text)
            
            if not re.match(r'^[0-9A-Fa-f]+$', text):
                return None
            
            if len(text) % 2 != 0:
                return None
            
            decoded = binascii.unhexlify(text)
            decoded_str = decoded.decode('utf-8', errors='ignore')
            
            printable_ratio = self._printable_ratio(decoded)
            if printable_ratio < 0.5:
                return None
            
            return DecodedString(
                original=data,
                decoded=decoded_str,
                encoding=EncodingType.HEX,
                confidence=min(0.85, printable_ratio)
            )
        except:
            return None
    
    def _try_url_decode(self, data: bytes) -> Optional[DecodedString]:
        """Try URL decoding."""
        try:
            if isinstance(data, bytes):
                text = data.decode('ascii', errors='ignore')
            else:
                text = data
            
            if '%' not in text:
                return None
            
            from urllib.parse import unquote
            decoded = unquote(text)
            
            if decoded == text:
                return None
            
            return DecodedString(
                original=data,
                decoded=decoded,
                encoding=EncodingType.URL_ENCODED,
                confidence=0.9
            )
        except:
            return None
    
    def _try_unicode_escape(self, data: bytes) -> Optional[DecodedString]:
        """Try Unicode escape decoding."""
        try:
            if isinstance(data, bytes):
                text = data.decode('ascii', errors='ignore')
            else:
                text = data
            
            if '\\u' not in text and '\\x' not in text:
                return None
            
            decoded = text.encode().decode('unicode_escape')
            
            if decoded == text:
                return None
            
            return DecodedString(
                original=data,
                decoded=decoded,
                encoding=EncodingType.UNICODE_ESCAPE,
                confidence=0.85
            )
        except:
            return None
    
    def _try_rot13(self, data: bytes) -> Optional[DecodedString]:
        """Try ROT13 decoding."""
        try:
            if isinstance(data, bytes):
                text = data.decode('ascii', errors='ignore')
            else:
                text = data
            
            # Only try if mostly alphabetic
            alpha_count = sum(1 for c in text if c.isalpha())
            if alpha_count / max(len(text), 1) < 0.7:
                return None
            
            import codecs
            decoded = codecs.decode(text, 'rot_13')
            
            # Check if it reveals readable words
            if decoded == text:
                return None
            
            return DecodedString(
                original=data,
                decoded=decoded,
                encoding=EncodingType.ROT13,
                confidence=0.5  # Low confidence - ROT13 always "decodes"
            )
        except:
            return None
    
    def _try_reverse(self, data: bytes) -> Optional[DecodedString]:
        """Try string reversal."""
        try:
            if isinstance(data, bytes):
                text = data.decode('utf-8', errors='ignore')
            else:
                text = data
            
            reversed_text = text[::-1]
            
            # Check if reversed looks more like readable text
            # Look for common words
            common_words = ['the', 'and', 'http', 'www', 'com', 'exe', 'dll']
            original_matches = sum(1 for w in common_words if w in text.lower())
            reversed_matches = sum(1 for w in common_words if w in reversed_text.lower())
            
            if reversed_matches <= original_matches:
                return None
            
            return DecodedString(
                original=data,
                decoded=reversed_text,
                encoding=EncodingType.REVERSE,
                confidence=0.6 + (reversed_matches * 0.1)
            )
        except:
            return None
    
    def _try_xor_common_keys(self, data: bytes) -> Optional[DecodedString]:
        """Try XOR with common keys."""
        if not isinstance(data, bytes):
            data = data.encode()
        
        best_result = None
        best_score = 0
        
        for key in self.COMMON_XOR_KEYS:
            decoded = self.xor_decode(data, key)
            score = self._score_decoded_text(decoded)
            
            if score > best_score and score > 0.5:
                best_score = score
                best_result = DecodedString(
                    original=data,
                    decoded=decoded.decode('utf-8', errors='ignore'),
                    encoding=EncodingType.XOR_SINGLE if len(key) == 1 else EncodingType.XOR_MULTI,
                    key=key,
                    confidence=score
                )
        
        return best_result
    
    # =========================================================================
    # XOR DECODING
    # =========================================================================
    
    @staticmethod
    def xor_decode(data: bytes, key: bytes) -> bytes:
        """XOR decode data with key."""
        return bytes([data[i] ^ key[i % len(key)] for i in range(len(data))])
    
    @staticmethod
    def xor_rolling(data: bytes, initial_key: int = 0) -> bytes:
        """XOR with rolling key (key increments each byte)."""
        result = []
        key = initial_key
        for byte in data:
            result.append(byte ^ (key & 0xFF))
            key += 1
        return bytes(result)
    
    @staticmethod
    def xor_detect_key(ciphertext: bytes, known_plaintext: bytes) -> bytes:
        """Detect XOR key from known plaintext."""
        key_len = min(len(ciphertext), len(known_plaintext))
        return bytes([ciphertext[i] ^ known_plaintext[i] for i in range(key_len)])
    
    def bruteforce_xor_single(self, data: bytes, min_score: float = 0.6) -> List[XORAnalysis]:
        """
        Brute-force single-byte XOR keys.
        
        Returns list of candidates sorted by score.
        """
        results = []
        
        for key in range(256):
            key_bytes = bytes([key])
            decoded = self.xor_decode(data, key_bytes)
            
            printable_ratio = self._printable_ratio(decoded)
            if printable_ratio < 0.5:
                continue
            
            score = self._score_decoded_text(decoded)
            if score >= min_score:
                decoded_str = decoded.decode('utf-8', errors='ignore')
                results.append(XORAnalysis(
                    key=key_bytes,
                    decoded=decoded_str,
                    score=score,
                    printable_ratio=printable_ratio
                ))
        
        results.sort(key=lambda x: x.score, reverse=True)
        return results[:10]  # Top 10 candidates
    
    def bruteforce_xor_multi(self, data: bytes, max_key_len: int = 8, 
                            min_score: float = 0.5) -> List[XORAnalysis]:
        """
        Brute-force multi-byte XOR keys using frequency analysis.
        """
        results = []
        
        for key_len in range(2, max_key_len + 1):
            # Use frequency analysis to find likely key bytes
            key = self._frequency_analysis_key(data, key_len)
            
            if key:
                decoded = self.xor_decode(data, key)
                score = self._score_decoded_text(decoded)
                
                if score >= min_score:
                    decoded_str = decoded.decode('utf-8', errors='ignore')
                    results.append(XORAnalysis(
                        key=key,
                        decoded=decoded_str,
                        score=score,
                        printable_ratio=self._printable_ratio(decoded)
                    ))
        
        results.sort(key=lambda x: x.score, reverse=True)
        return results[:5]
    
    def _frequency_analysis_key(self, data: bytes, key_len: int) -> Optional[bytes]:
        """Use frequency analysis to find XOR key."""
        # Assume space (0x20) is most common character in plaintext
        key = []
        for offset in range(key_len):
            # Get bytes at this key position
            column = data[offset::key_len]
            if not column:
                return None
            
            # Find most frequent byte
            freq = {}
            for b in column:
                freq[b] = freq.get(b, 0) + 1
            
            most_common = max(freq, key=freq.get)
            
            # Assume it XORs to space
            key_byte = most_common ^ 0x20
            key.append(key_byte)
        
        return bytes(key)
    
    # =========================================================================
    # RC4 DECRYPTION
    # =========================================================================
    
    @staticmethod
    def rc4_decrypt(data: bytes, key: bytes) -> bytes:
        """RC4 decryption."""
        # Key-scheduling algorithm (KSA)
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) % 256
            S[i], S[j] = S[j], S[i]
        
        # Pseudo-random generation algorithm (PRGA)
        i = j = 0
        result = []
        for byte in data:
            i = (i + 1) % 256
            j = (j + S[i]) % 256
            S[i], S[j] = S[j], S[i]
            k = S[(S[i] + S[j]) % 256]
            result.append(byte ^ k)
        
        return bytes(result)
    
    def try_rc4_common_keys(self, data: bytes) -> List[DecodedString]:
        """Try RC4 with common keys."""
        common_keys = [
            b'password', b'secret', b'key', b'admin', b'root',
            b'malware', b'loader', b'config', b'data',
        ]
        
        results = []
        for key in common_keys:
            try:
                decoded = self.rc4_decrypt(data, key)
                score = self._score_decoded_text(decoded)
                
                if score > 0.5:
                    results.append(DecodedString(
                        original=data,
                        decoded=decoded.decode('utf-8', errors='ignore'),
                        encoding=EncodingType.RC4,
                        key=key,
                        confidence=score
                    ))
            except:
                continue
        
        return results
    
    # =========================================================================
    # SCORING AND UTILITIES
    # =========================================================================
    
    def _printable_ratio(self, data: bytes) -> float:
        """Calculate ratio of printable characters."""
        if not data:
            return 0.0
        printable = sum(1 for b in data if self.PRINTABLE_MIN <= b <= self.PRINTABLE_MAX)
        return printable / len(data)
    
    def _score_decoded_text(self, data: bytes) -> float:
        """Score decoded text based on how "readable" it looks."""
        if not data:
            return 0.0
        
        score = 0.0
        
        # Printable ratio
        printable_ratio = self._printable_ratio(data)
        score += printable_ratio * 0.3
        
        # Check for common patterns
        try:
            text = data.decode('utf-8', errors='ignore').lower()
        except:
            return score
        
        # Common words
        common_words = ['the', 'and', 'is', 'in', 'to', 'of', 'a', 'for']
        word_matches = sum(1 for w in common_words if w in text)
        score += min(word_matches * 0.05, 0.2)
        
        # URL patterns
        if re.search(r'https?://', text):
            score += 0.2
        
        # File path patterns
        if re.search(r'[a-z]:\\', text.lower()) or '/' in text:
            score += 0.1
        
        # Email pattern
        if re.search(r'@\w+\.\w+', text):
            score += 0.1
        
        # Vowel distribution (English text)
        vowels = sum(1 for c in text if c in 'aeiou')
        if 0.2 <= vowels / max(len(text), 1) <= 0.5:
            score += 0.1
        
        return min(score, 1.0)
    
    def find_encoded_strings(self, data: bytes, min_length: int = 8) -> List[Tuple[int, bytes, EncodingType]]:
        """
        Scan binary data for potentially encoded strings.
        
        Returns list of (offset, data, likely_encoding).
        """
        results = []
        
        # Find Base64-like patterns
        base64_pattern = re.compile(rb'[A-Za-z0-9+/]{20,}={0,2}')
        for match in base64_pattern.finditer(data):
            results.append((match.start(), match.group(), EncodingType.BASE64))
        
        # Find hex strings
        hex_pattern = re.compile(rb'(?:[0-9A-Fa-f]{2}){8,}')
        for match in hex_pattern.finditer(data):
            results.append((match.start(), match.group(), EncodingType.HEX))
        
        # Find high-entropy regions (possible XOR)
        window_size = 32
        for i in range(0, len(data) - window_size, window_size):
            window = data[i:i + window_size]
            entropy = self._calculate_entropy(window)
            if 4.0 < entropy < 7.5:  # Suspicious range
                results.append((i, window, EncodingType.XOR_SINGLE))
        
        return results
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy."""
        import math
        if not data:
            return 0.0
        
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        entropy = 0.0
        for count in freq:
            if count > 0:
                p = count / len(data)
                entropy -= p * math.log2(p)
        
        return entropy
    
    def get_results(self) -> List[DecodedString]:
        """Get all decoded results."""
        with self._lock:
            return self._results.copy()
    
    def clear(self):
        """Clear results."""
        with self._lock:
            self._results.clear()


# Convenience functions
def decode_base64(data: str) -> Optional[str]:
    """Quick Base64 decode."""
    try:
        return base64.b64decode(data).decode('utf-8')
    except:
        return None

def decode_xor(data: bytes, key: bytes) -> bytes:
    """Quick XOR decode."""
    return StringDecoder.xor_decode(data, key)

def bruteforce_xor(data: bytes) -> List[XORAnalysis]:
    """Quick XOR brute-force."""
    return StringDecoder().bruteforce_xor_single(data)


