"""
Crypto Detector - Identify cryptographic algorithms and constants
Helps identify encryption usage in malware samples
"""

from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass
import re


@dataclass
class CryptoSignature:
    """Detected cryptographic signature."""
    algorithm: str
    type: str  # "constant", "function", "string"
    offset: int
    size: int
    confidence: str  # "high", "medium", "low"
    description: str


class CryptoDetector:
    """
    Detect cryptographic algorithms and constants in binaries.
    
    Identifies:
    - AES/Rijndael S-boxes and constants
    - RSA/DES/3DES constants
    - MD5/SHA constants
    - RC4 initialization patterns
    - Crypto library strings
    """
    
    # AES S-box (first 16 bytes for detection)
    AES_SBOX_START = bytes([
        0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
        0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76
    ])
    
    # AES inverse S-box (first 16 bytes)
    AES_INV_SBOX_START = bytes([
        0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38,
        0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb
    ])
    
    # DES initial permutation table (partial)
    DES_IP_TABLE = bytes([
        58, 50, 42, 34, 26, 18, 10, 2,
        60, 52, 44, 36, 28, 20, 12, 4
    ])
    
    # MD5 sine table constants (as 32-bit little-endian)
    MD5_CONSTANTS = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501
    ]
    
    # SHA-1 initial hash values
    SHA1_INIT = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0]
    
    # SHA-256 initial hash values
    SHA256_INIT = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ]
    
    # Crypto-related strings to search for
    CRYPTO_STRINGS = [
        "AES", "Rijndael", "DES", "3DES", "TripleDES",
        "RSA", "DSA", "ECDSA", "Diffie-Hellman",
        "MD5", "SHA1", "SHA256", "SHA512",
        "RC4", "RC2", "Blowfish", "Twofish",
        "CryptAcquireContext", "CryptGenRandom",
        "CryptEncrypt", "CryptDecrypt",
        "BCryptOpenAlgorithmProvider", "BCryptEncrypt",
        "OpenSSL", "CryptoAPI", "libcrypto",
        "-----BEGIN", "-----END",
        "CERTIFICATE", "PRIVATE KEY", "PUBLIC KEY"
    ]
    
    def __init__(self):
        pass
    
    def analyze_file(self, file_path: str) -> List[CryptoSignature]:
        """
        Analyze file for cryptographic signatures.
        
        Args:
            file_path: Path to binary file
        
        Returns:
            List of detected crypto signatures
        """
        signatures = []
        
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            
            # Check for AES S-box
            offset = data.find(self.AES_SBOX_START)
            if offset != -1:
                signatures.append(CryptoSignature(
                    algorithm="AES/Rijndael",
                    type="constant",
                    offset=offset,
                    size=256,
                    confidence="high",
                    description="AES S-box detected - likely AES encryption"
                ))
            
            # Check for AES inverse S-box
            offset = data.find(self.AES_INV_SBOX_START)
            if offset != -1:
                signatures.append(CryptoSignature(
                    algorithm="AES/Rijndael",
                    type="constant",
                    offset=offset,
                    size=256,
                    confidence="high",
                    description="AES inverse S-box detected - likely AES decryption"
                ))
            
            # Check for DES IP table
            offset = data.find(self.DES_IP_TABLE)
            if offset != -1:
                signatures.append(CryptoSignature(
                    algorithm="DES/3DES",
                    type="constant",
                    offset=offset,
                    size=64,
                    confidence="high",
                    description="DES initial permutation table"
                ))
            
            # Check for MD5 constants
            for const in self.MD5_CONSTANTS[:4]:
                const_bytes = const.to_bytes(4, 'little')
                offset = data.find(const_bytes)
                if offset != -1:
                    signatures.append(CryptoSignature(
                        algorithm="MD5",
                        type="constant",
                        offset=offset,
                        size=4,
                        confidence="medium",
                        description="MD5 sine table constant"
                    ))
                    break
            
            # Check for SHA-1 init values
            for const in self.SHA1_INIT:
                const_bytes = const.to_bytes(4, 'big')
                offset = data.find(const_bytes)
                if offset != -1:
                    signatures.append(CryptoSignature(
                        algorithm="SHA-1",
                        type="constant",
                        offset=offset,
                        size=20,
                        confidence="medium",
                        description="SHA-1 initialization constant"
                    ))
                    break
            
            # Check for SHA-256 init values
            for const in self.SHA256_INIT[:4]:
                const_bytes = const.to_bytes(4, 'big')
                offset = data.find(const_bytes)
                if offset != -1:
                    signatures.append(CryptoSignature(
                        algorithm="SHA-256",
                        type="constant",
                        offset=offset,
                        size=32,
                        confidence="medium",
                        description="SHA-256 initialization constant"
                    ))
                    break
            
            # Search for crypto strings
            for crypto_str in self.CRYPTO_STRINGS:
                # ASCII search
                pattern = crypto_str.encode('ascii')
                offset = data.find(pattern)
                if offset != -1:
                    signatures.append(CryptoSignature(
                        algorithm=crypto_str,
                        type="string",
                        offset=offset,
                        size=len(pattern),
                        confidence="low" if len(crypto_str) <= 3 else "medium",
                        description=f"Crypto-related string: {crypto_str}"
                    ))
                
                # Wide string search (UTF-16LE)
                pattern = crypto_str.encode('utf-16-le')
                offset = data.find(pattern)
                if offset != -1:
                    signatures.append(CryptoSignature(
                        algorithm=crypto_str,
                        type="string",
                        offset=offset,
                        size=len(pattern),
                        confidence="low" if len(crypto_str) <= 3 else "medium",
                        description=f"Crypto-related wide string: {crypto_str}"
                    ))
        
        except Exception:
            pass
        
        # Remove duplicates and sort by offset
        seen = set()
        unique = []
        for sig in signatures:
            key = (sig.algorithm, sig.offset)
            if key not in seen:
                seen.add(key)
                unique.append(sig)
        
        unique.sort(key=lambda s: s.offset)
        return unique
    
    def get_summary(self, signatures: List[CryptoSignature]) -> Dict[str, List[str]]:
        """Get summary of detected algorithms by confidence level."""
        summary = {"high": [], "medium": [], "low": []}
        
        seen = set()
        for sig in signatures:
            if sig.algorithm not in seen:
                seen.add(sig.algorithm)
                summary[sig.confidence].append(sig.algorithm)
        
        return summary
    
    def has_encryption(self, signatures: List[CryptoSignature]) -> bool:
        """Check if any strong encryption is detected."""
        strong_crypto = {"AES/Rijndael", "DES/3DES", "RSA", "Blowfish", "Twofish"}
        return any(sig.algorithm in strong_crypto and sig.confidence == "high" 
                   for sig in signatures)


