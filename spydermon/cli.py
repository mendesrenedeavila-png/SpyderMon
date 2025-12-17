"""
CLI Interface - Command-line interface for SpyderMon
Supports automation and scripting
"""

import argparse
import sys
import os
import json
from typing import Optional


def create_parser() -> argparse.ArgumentParser:
    """Create argument parser for CLI."""
    parser = argparse.ArgumentParser(
        prog="spydermon",
        description="SpyderMon - Advanced Process Monitor & Malware Analyzer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  spydermon --file malware.exe --analyze           Analyze a file
  spydermon --file sample.exe --report json        Export JSON report
  spydermon --file sample.exe --yara               Run YARA scan
  spydermon --file sample.exe --virustotal         Check VirusTotal
  spydermon --gui                                  Launch GUI mode
        """
    )
    
    # File input
    parser.add_argument(
        "-f", "--file",
        help="Path to file to analyze",
        type=str
    )
    
    # Analysis options
    parser.add_argument(
        "-a", "--analyze",
        help="Perform full analysis",
        action="store_true"
    )
    
    parser.add_argument(
        "--pe",
        help="Show PE analysis",
        action="store_true"
    )
    
    parser.add_argument(
        "--strings",
        help="Extract strings from file",
        action="store_true"
    )
    
    parser.add_argument(
        "--entropy",
        help="Calculate entropy",
        action="store_true"
    )
    
    parser.add_argument(
        "--crypto",
        help="Detect cryptographic signatures",
        action="store_true"
    )
    
    parser.add_argument(
        "--yara",
        help="Run YARA scan",
        action="store_true"
    )
    
    parser.add_argument(
        "--virustotal",
        help="Check VirusTotal (requires API key)",
        action="store_true"
    )
    
    # Output options
    parser.add_argument(
        "-o", "--output",
        help="Output file path",
        type=str
    )
    
    parser.add_argument(
        "--report",
        help="Generate report (json, pdf, html)",
        type=str,
        choices=["json", "pdf", "html"]
    )
    
    parser.add_argument(
        "--export-misp",
        help="Export to MISP format",
        action="store_true"
    )
    
    # GUI mode
    parser.add_argument(
        "--gui",
        help="Launch GUI mode",
        action="store_true"
    )
    
    # Verbosity
    parser.add_argument(
        "-v", "--verbose",
        help="Increase verbosity",
        action="count",
        default=0
    )
    
    parser.add_argument(
        "-q", "--quiet",
        help="Suppress output",
        action="store_true"
    )
    
    parser.add_argument(
        "--version",
        help="Show version",
        action="version",
        version="SpyderMon 1.0.0"
    )
    
    return parser


def run_cli(args: argparse.Namespace) -> int:
    """Run CLI with parsed arguments."""
    
    # If no arguments or --gui, launch GUI
    if args.gui or (not args.file and not any([
        args.analyze, args.pe, args.strings, args.entropy,
        args.crypto, args.yara, args.virustotal
    ])):
        return launch_gui()
    
    # Require file for analysis commands
    if not args.file:
        print("Error: --file is required for analysis", file=sys.stderr)
        return 1
    
    if not os.path.exists(args.file):
        print(f"Error: File not found: {args.file}", file=sys.stderr)
        return 1
    
    results = {}
    
    # PE Analysis
    if args.pe or args.analyze:
        if not args.quiet:
            print(f"Analyzing PE: {args.file}")
        try:
            from spydermon.utils.pe_analyzer import PEAnalyzer
            analyzer = PEAnalyzer()
            analysis = analyzer.analyze(args.file)
            results["pe"] = {
                "type": analysis.file_type,
                "arch": analysis.architecture,
                "md5": analysis.hash_info.md5,
                "sha256": analysis.hash_info.sha256,
                "imports": len(analysis.imports),
                "sections": len(analysis.sections)
            }
            if not args.quiet:
                print(f"  Type: {analysis.file_type}")
                print(f"  Architecture: {analysis.architecture}")
                print(f"  MD5: {analysis.hash_info.md5}")
                print(f"  SHA256: {analysis.hash_info.sha256}")
        except Exception as e:
            print(f"PE Analysis error: {e}", file=sys.stderr)
    
    # Entropy
    if args.entropy or args.analyze:
        if not args.quiet:
            print("Calculating entropy...")
        try:
            from spydermon.utils.entropy_analyzer import EntropyAnalyzer
            analyzer = EntropyAnalyzer()
            entropy = analyzer.get_file_average_entropy(args.file)
            classification = analyzer.classify_entropy(entropy)
            results["entropy"] = {
                "value": round(entropy, 2),
                "classification": classification
            }
            if not args.quiet:
                print(f"  Entropy: {entropy:.2f} ({classification})")
        except Exception as e:
            print(f"Entropy error: {e}", file=sys.stderr)
    
    # Crypto detection
    if args.crypto or args.analyze:
        if not args.quiet:
            print("Detecting crypto signatures...")
        try:
            from spydermon.utils.crypto_detector import CryptoDetector
            detector = CryptoDetector()
            signatures = detector.analyze_file(args.file)
            results["crypto"] = [
                {"algorithm": s.algorithm, "confidence": s.confidence}
                for s in signatures[:10]
            ]
            if not args.quiet:
                for sig in signatures[:5]:
                    print(f"  {sig.algorithm} ({sig.confidence})")
        except Exception as e:
            print(f"Crypto detection error: {e}", file=sys.stderr)
    
    # Strings
    if args.strings:
        if not args.quiet:
            print("Extracting strings...")
        try:
            from spydermon.utils.strings_extractor import StringsExtractor
            extractor = StringsExtractor()
            strings = extractor.extract_from_file(args.file)
            results["strings"] = strings[:100]
            if not args.quiet:
                print(f"  Found {len(strings)} strings")
        except Exception as e:
            print(f"Strings error: {e}", file=sys.stderr)
    
    # YARA scan
    if args.yara:
        if not args.quiet:
            print("Running YARA scan...")
        try:
            from spydermon.utils.yara_scanner import YaraScanner
            scanner = YaraScanner()
            result = scanner.scan_file(args.file)
            results["yara"] = [
                {"rule": m.rule, "tags": m.tags}
                for m in result.matches
            ]
            if not args.quiet:
                for match in result.matches:
                    print(f"  {match.rule}: {match.description}")
        except Exception as e:
            print(f"YARA error: {e}", file=sys.stderr)
    
    # Output results
    if args.output or args.report == "json":
        output_path = args.output or f"{args.file}.json"
        with open(output_path, 'w') as f:
            json.dump(results, f, indent=2)
        if not args.quiet:
            print(f"\nResults saved to: {output_path}")
    
    return 0


def launch_gui() -> int:
    """Launch GUI mode."""
    try:
        from spydermon.__main__ import main
        main()
        return 0
    except Exception as e:
        print(f"Error launching GUI: {e}", file=sys.stderr)
        return 1


def main():
    """Main entry point for CLI."""
    parser = create_parser()
    args = parser.parse_args()
    sys.exit(run_cli(args))


if __name__ == "__main__":
    main()


