#!/usr/bin/env python3
"""
Orion Network Scanner
=====================

A comprehensive network reconnaissance tool for authorized security assessments.

FEATURES:
- Host discovery (ping sweep, TCP ping)
- Port scanning (TCP connect)
- Service detection and banner grabbing
- OS fingerprinting
- Multi-format reporting (JSON, CSV, HTML)

USAGE:
    python orion.py -t 192.168.1.0/24 -p common
    python orion.py -t 10.0.0.1 -p 1-1000 --service-scan
    python orion.py -t target.com -p common -O -o report

LEGAL NOTICE:
This tool is intended for authorized security testing only.
Unauthorized network scanning may violate local, state, and federal laws.
Always obtain proper authorization before scanning any network.

Author: Security Research Portfolio
Version: 1.0.0
"""

import argparse
import sys
import time
import socket
from datetime import datetime
from typing import List, Optional

# Import scanner modules
from scanner.host_discovery import HostDiscovery, HostResult
from scanner.port_scanner import PortScanner, PortState, COMMON_PORTS
from scanner.service_detection import ServiceDetector
from scanner.os_fingerprint import OSFingerprinter
from scanner.reporter import (
    ReportGenerator,
    ScanReport,
    ScanResult
)


# ASCII Art Banner
BANNER = r"""
   ____       _                 _____
  / __ \     (_)               / ____|
 | |  | |_ __ _  ___  _ __    | (___   ___ __ _ _ __  _ __   ___ _ __
 | |  | | '__| |/ _ \| '_ \    \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 | |__| | |  | | (_) | | | |   ____) | (_| (_| | | | | | | |  __/ |
  \____/|_|  |_|\___/|_| |_|  |_____/ \___\__,_|_| |_|_| |_|\___|_|

  Network Reconnaissance Tool v1.0.0
  For Authorized Security Testing Only
"""

# Version information
VERSION = "1.0.0"


def print_banner():
    """Print the ASCII art banner."""
    print("\033[36m" + BANNER + "\033[0m")  # Cyan color


def parse_ports(port_spec: str) -> List[int]:
    """
    Parse port specification into list of ports.

    Supports:
    - 'common': Common ports list
    - '80': Single port
    - '80,443,8080': Comma-separated
    - '1-1000': Range
    - '80,443,1000-2000': Mixed

    Args:
        port_spec: Port specification string

    Returns:
        List of port numbers
    """
    if port_spec.lower() == 'common':
        return COMMON_PORTS.copy()

    if port_spec.lower() == 'quick':
        return [21, 22, 23, 25, 53, 80, 110, 135, 139, 143,
                443, 445, 993, 995, 1433, 3306, 3389, 5432, 5900, 8080]

    if port_spec.lower() == 'all':
        return list(range(1, 65536))

    ports = set()

    for part in port_spec.split(','):
        part = part.strip()
        if '-' in part:
            try:
                start, end = part.split('-')
                ports.update(range(int(start), int(end) + 1))
            except ValueError:
                print(f"[!] Invalid port range: {part}")
                sys.exit(1)
        else:
            try:
                ports.add(int(part))
            except ValueError:
                print(f"[!] Invalid port: {part}")
                sys.exit(1)

    # Validate port numbers
    for port in ports:
        if not 1 <= port <= 65535:
            print(f"[!] Port out of range: {port}")
            sys.exit(1)

    return sorted(list(ports))


def create_parser() -> argparse.ArgumentParser:
    """
    Create and configure argument parser.

    Returns:
        Configured ArgumentParser instance
    """
    parser = argparse.ArgumentParser(
        prog='orion',
        description='Orion Network Scanner - Comprehensive network reconnaissance tool',
        epilog='Example: python orion.py -t 192.168.1.0/24 -p common --service-scan',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )

    # Target specification
    target_group = parser.add_argument_group('Target Specification')
    target_group.add_argument(
        '-t', '--target',
        required=True,
        help='Target specification (IP, CIDR, range, or hostname)'
    )

    # Scan options
    scan_group = parser.add_argument_group('Scan Options')
    scan_group.add_argument(
        '-p', '--ports',
        default='common',
        help='Ports to scan: common, quick, all, or specific (e.g., 80,443,1-1000)'
    )
    scan_group.add_argument(
        '--host-discovery',
        choices=['icmp', 'tcp', 'combined', 'skip'],
        default='icmp',
        help='Host discovery method (default: icmp)'
    )
    scan_group.add_argument(
        '-sS', '--service-scan',
        action='store_true',
        help='Enable service detection and banner grabbing'
    )
    scan_group.add_argument(
        '-O', '--os-detection',
        action='store_true',
        help='Enable OS fingerprinting'
    )
    scan_group.add_argument(
        '--skip-ping',
        action='store_true',
        help='Skip host discovery, scan all targets'
    )

    # Performance options
    perf_group = parser.add_argument_group('Performance Options')
    perf_group.add_argument(
        '--timeout',
        type=float,
        default=1.0,
        help='Timeout for connections in seconds (default: 1.0)'
    )
    perf_group.add_argument(
        '--threads',
        type=int,
        default=100,
        help='Maximum number of concurrent threads (default: 100)'
    )
    perf_group.add_argument(
        '--rate-limit',
        type=float,
        default=0.01,
        help='Delay between probes in seconds (default: 0.01)'
    )

    # Output options
    output_group = parser.add_argument_group('Output Options')
    output_group.add_argument(
        '-o', '--output',
        help='Output file base name (generates .json, .csv, .html)'
    )
    output_group.add_argument(
        '--output-dir',
        default='.',
        help='Directory for output files (default: current directory)'
    )
    output_group.add_argument(
        '-oJ', '--output-json',
        help='Output JSON file path'
    )
    output_group.add_argument(
        '-oC', '--output-csv',
        help='Output CSV file path'
    )
    output_group.add_argument(
        '-oH', '--output-html',
        help='Output HTML file path'
    )
    output_group.add_argument(
        '-v', '--verbose',
        action='store_true',
        help='Enable verbose output'
    )
    output_group.add_argument(
        '-q', '--quiet',
        action='store_true',
        help='Minimal output (errors only)'
    )

    # Misc options
    misc_group = parser.add_argument_group('Miscellaneous')
    misc_group.add_argument(
        '--version',
        action='version',
        version=f'Orion Network Scanner v{VERSION}'
    )
    misc_group.add_argument(
        '--legal',
        action='store_true',
        help='Display legal disclaimer and exit'
    )

    return parser


def print_legal_disclaimer():
    """Print legal disclaimer and usage guidelines."""
    disclaimer = """
================================================================================
                           LEGAL DISCLAIMER
================================================================================

Orion Network Scanner is designed for AUTHORIZED SECURITY TESTING ONLY.

BEFORE USING THIS TOOL:
1. Ensure you have WRITTEN AUTHORIZATION to scan the target network
2. Understand your organization's security testing policies
3. Be aware of applicable laws in your jurisdiction

UNAUTHORIZED ACCESS WARNING:
- Unauthorized network scanning may violate:
  * Computer Fraud and Abuse Act (CFAA) - United States
  * Computer Misuse Act - United Kingdom
  * Similar laws in other jurisdictions

- Potential consequences include:
  * Criminal prosecution
  * Civil liability
  * Loss of employment
  * Academic disciplinary action

RESPONSIBLE USE:
- Always obtain explicit permission before scanning
- Document your authorization
- Limit scans to authorized scope
- Use rate limiting to avoid disruption
- Handle discovered data confidentially

By using this tool, you acknowledge that:
- You understand these warnings
- You accept full responsibility for your actions
- You have proper authorization to perform the scan

================================================================================
"""
    print(disclaimer)


def main():
    """Main entry point for the scanner."""
    parser = create_parser()
    args = parser.parse_args()

    # Handle legal disclaimer
    if args.legal:
        print_legal_disclaimer()
        sys.exit(0)

    # Print banner unless quiet mode
    if not args.quiet:
        print_banner()
        print()

    # Parse target and ports
    target = args.target
    ports = parse_ports(args.ports)

    if not args.quiet:
        print(f"[*] Target: {target}")
        print(f"[*] Ports: {len(ports)} ports selected")
        print(f"[*] Timeout: {args.timeout}s, Threads: {args.threads}")
        print()

    # Initialize scan report
    report = ScanReport(
        target=target,
        start_time=datetime.now(),
        scan_type="comprehensive" if args.service_scan and args.os_detection else "basic",
        options={
            "ports": args.ports,
            "host_discovery": args.host_discovery,
            "service_scan": args.service_scan,
            "os_detection": args.os_detection,
            "timeout": args.timeout,
            "threads": args.threads
        }
    )

    # Phase 1: Host Discovery
    alive_hosts = []

    if args.skip_ping or args.host_discovery == 'skip':
        if not args.quiet:
            print("[*] Skipping host discovery...")
        # Parse all targets as alive
        discovery = HostDiscovery()
        for ip in discovery.parse_target(target):
            alive_hosts.append(ip)
    else:
        if not args.quiet:
            print(f"[*] Phase 1: Host Discovery ({args.host_discovery})")
            print("-" * 50)

        discovery = HostDiscovery(
            timeout=args.timeout,
            max_threads=min(args.threads, 50),  # Limit for discovery
            rate_limit=args.rate_limit,
            verbose=args.verbose
        )

        discovery_results = discovery.discover(
            target,
            method=args.host_discovery
        )

        for result in discovery_results:
            if result.is_alive:
                alive_hosts.append(result.ip_address)
                if not args.quiet:
                    rtt = f" ({result.response_time:.2f}ms)" if result.response_time else ""
                    print(f"[+] Host alive: {result.ip_address}{rtt}")

        if not args.quiet:
            print(f"\n[*] Found {len(alive_hosts)} alive hosts")
            print()

    if not alive_hosts:
        if not args.quiet:
            print("[!] No alive hosts found. Exiting.")
        sys.exit(0)

    # Phase 2: Port Scanning
    if not args.quiet:
        print("[*] Phase 2: Port Scanning")
        print("-" * 50)

    scanner = PortScanner(
        timeout=args.timeout,
        max_threads=args.threads,
        rate_limit=args.rate_limit,
        verbose=args.verbose,
        grab_banners=args.service_scan
    )

    # Initialize service detector and OS fingerprinter if needed
    service_detector = None
    os_fingerprinter = None

    if args.service_scan:
        service_detector = ServiceDetector(
            timeout=args.timeout + 1,
            verbose=args.verbose
        )

    if args.os_detection:
        os_fingerprinter = OSFingerprinter(
            timeout=args.timeout,
            verbose=args.verbose
        )

    # Scan each alive host
    for host_ip in alive_hosts:
        if not args.quiet:
            print(f"\n[*] Scanning {host_ip}...")

        # Resolve hostname
        hostname = None
        try:
            hostname = socket.gethostbyaddr(host_ip)[0]
        except socket.herror:
            pass

        # Create scan result
        scan_result = ScanResult(
            ip_address=host_ip,
            hostname=hostname,
            is_alive=True
        )

        # Port scan
        port_results = scanner.scan(host_ip, ports=ports)
        scan_result.ports = port_results

        # Get open ports
        open_ports = [p for p in port_results if p.state == PortState.OPEN]

        if not args.quiet:
            if open_ports:
                for port in open_ports:
                    service = port.service or "unknown"
                    banner_info = ""
                    if port.banner:
                        banner_info = f" | {port.banner[:40]}..."
                    print(f"    [+] {port.port}/tcp open ({service}){banner_info}")
            else:
                print(f"    [-] No open ports found")

        # Service detection on open ports
        if args.service_scan and open_ports and service_detector:
            if args.verbose:
                print(f"    [*] Detecting services...")

            open_port_nums = [p.port for p in open_ports]
            service_results = service_detector.detect_multiple(
                host_ip,
                open_port_nums
            )
            scan_result.services = service_results

            if not args.quiet and args.verbose:
                for svc in service_results:
                    if svc.product:
                        print(f"    [+] Port {svc.port}: {svc.product} "
                              f"{svc.version or ''} ({svc.confidence}%)")

        # OS fingerprinting
        if args.os_detection and os_fingerprinter:
            if args.verbose:
                print(f"    [*] Fingerprinting OS...")

            banners = {}
            for port in open_ports:
                if port.banner:
                    banners[port.port] = port.banner

            os_result = os_fingerprinter.fingerprint(
                host_ip,
                open_ports=[p.port for p in open_ports],
                banners=banners
            )
            scan_result.os_guess = os_result

            if not args.quiet:
                print(f"    [*] OS: {os_result.os_name or os_result.os_family.value} "
                      f"({os_result.confidence}% confidence)")

        report.hosts.append(scan_result)

    # Complete report
    report.end_time = datetime.now()
    duration = (report.end_time - report.start_time).total_seconds()

    # Print summary
    if not args.quiet:
        print("\n" + "=" * 60)
        print("SCAN SUMMARY")
        print("=" * 60)
        summary = report.get_summary()
        print(f"Hosts scanned: {summary['total_hosts_scanned']}")
        print(f"Hosts alive: {summary['hosts_alive']}")
        print(f"Total open ports: {summary['total_open_ports']}")
        print(f"Scan duration: {duration:.2f} seconds")
        print("=" * 60)

    # Generate reports
    generator = ReportGenerator(verbose=args.verbose)

    if args.output:
        paths = generator.generate_all(
            report,
            args.output_dir,
            args.output
        )
        if not args.quiet:
            print(f"\n[*] Reports saved:")
            for fmt, path in paths.items():
                print(f"    - {fmt.upper()}: {path}")

    if args.output_json:
        generator.generate_json(report, args.output_json)
        if not args.quiet:
            print(f"[*] JSON report: {args.output_json}")

    if args.output_csv:
        generator.generate_csv(report, args.output_csv)
        if not args.quiet:
            print(f"[*] CSV report: {args.output_csv}")

    if args.output_html:
        generator.generate_html(report, args.output_html)
        if not args.quiet:
            print(f"[*] HTML report: {args.output_html}")

    if not args.quiet:
        print("\n[*] Scan complete!")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[!] Scan interrupted by user")
        sys.exit(130)
    except PermissionError:
        print("[!] Permission denied. Some operations may require elevated privileges.")
        sys.exit(1)
    except Exception as e:
        print(f"[!] Error: {e}")
        sys.exit(1)
