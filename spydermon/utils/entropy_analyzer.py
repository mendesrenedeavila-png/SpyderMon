"""
Entropy Analysis - Calculate and visualize entropy of binary sections
Helps identify packed, encrypted, or compressed regions
"""

import math
from typing import List, Dict, Tuple, Optional
from dataclasses import dataclass


@dataclass
class EntropyResult:
    """Entropy analysis result for a section."""
    name: str
    offset: int
    size: int
    entropy: float
    classification: str  # "low", "normal", "high", "packed"
    
    @property
    def is_suspicious(self) -> bool:
        """Check if entropy indicates suspicious content."""
        return self.entropy > 7.0 or self.classification == "packed"


class EntropyAnalyzer:
    """
    Calculate Shannon entropy of binary data.
    
    Entropy Scale:
    - 0.0 - 1.0: Very low (null bytes, repeated patterns)
    - 1.0 - 4.0: Low (readable text, code)
    - 4.0 - 6.0: Normal (typical executable code)
    - 6.0 - 7.5: High (compressed data)
    - 7.5 - 8.0: Very high (encrypted or packed)
    """
    
    # Classification thresholds
    THRESHOLD_LOW = 2.0
    THRESHOLD_NORMAL = 5.5
    THRESHOLD_HIGH = 7.0
    THRESHOLD_PACKED = 7.5
    
    def __init__(self):
        pass
    
    def calculate_entropy(self, data: bytes) -> float:
        """
        Calculate Shannon entropy of data.
        
        Args:
            data: Binary data to analyze
        
        Returns:
            Entropy value (0.0 - 8.0)
        """
        if not data:
            return 0.0
        
        # Count byte frequencies
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        # Calculate entropy
        length = len(data)
        entropy = 0.0
        
        for count in freq:
            if count > 0:
                p = count / length
                entropy -= p * math.log2(p)
        
        return entropy
    
    def classify_entropy(self, entropy: float) -> str:
        """Classify entropy level."""
        if entropy < self.THRESHOLD_LOW:
            return "low"
        elif entropy < self.THRESHOLD_NORMAL:
            return "normal"
        elif entropy < self.THRESHOLD_HIGH:
            return "high"
        elif entropy < self.THRESHOLD_PACKED:
            return "packed"
        else:
            return "encrypted"
    
    def analyze_file(self, file_path: str, chunk_size: int = 256) -> List[Tuple[int, float]]:
        """
        Analyze entropy across entire file.
        
        Args:
            file_path: Path to file
            chunk_size: Size of chunks to analyze
        
        Returns:
            List of (offset, entropy) tuples
        """
        results = []
        
        try:
            with open(file_path, 'rb') as f:
                offset = 0
                while True:
                    chunk = f.read(chunk_size)
                    if not chunk:
                        break
                    
                    entropy = self.calculate_entropy(chunk)
                    results.append((offset, entropy))
                    offset += len(chunk)
        except Exception:
            pass
        
        return results
    
    def analyze_pe_sections(self, pe_analysis) -> List[EntropyResult]:
        """
        Analyze entropy of PE file sections.
        
        Args:
            pe_analysis: PEAnalysis object from pe_analyzer
        
        Returns:
            List of EntropyResult for each section
        """
        results = []
        
        try:
            # Read file
            with open(pe_analysis.file_path, 'rb') as f:
                file_data = f.read()
            
            for section in pe_analysis.sections:
                # Get section data
                offset = section.raw_data_offset
                size = section.raw_data_size
                
                if offset > 0 and size > 0:
                    section_data = file_data[offset:offset + size]
                    entropy = self.calculate_entropy(section_data)
                else:
                    entropy = 0.0
                
                classification = self.classify_entropy(entropy)
                
                results.append(EntropyResult(
                    name=section.name,
                    offset=offset,
                    size=size,
                    entropy=round(entropy, 2),
                    classification=classification
                ))
        except Exception:
            pass
        
        return results
    
    def get_file_average_entropy(self, file_path: str) -> float:
        """Get average entropy of entire file."""
        try:
            with open(file_path, 'rb') as f:
                data = f.read()
            return self.calculate_entropy(data)
        except:
            return 0.0
    
    def detect_packed_sections(self, results: List[EntropyResult]) -> List[str]:
        """Get names of sections that appear packed/encrypted."""
        return [r.name for r in results if r.is_suspicious]
    
    def generate_entropy_map(
        self,
        file_path: str,
        width: int = 100,
        chunk_size: int = 1024
    ) -> List[List[float]]:
        """
        Generate 2D entropy map for visualization.
        
        Args:
            file_path: Path to file
            width: Width of the map (chunks per row)
            chunk_size: Size of each chunk
        
        Returns:
            2D list of entropy values
        """
        entropy_data = self.analyze_file(file_path, chunk_size)
        
        if not entropy_data:
            return []
        
        # Convert to 2D
        rows = []
        current_row = []
        
        for offset, entropy in entropy_data:
            current_row.append(entropy)
            if len(current_row) >= width:
                rows.append(current_row)
                current_row = []
        
        if current_row:
            # Pad last row
            while len(current_row) < width:
                current_row.append(0.0)
            rows.append(current_row)
        
        return rows


