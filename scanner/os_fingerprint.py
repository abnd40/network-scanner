"""
OS Fingerprinting Module
========================

This module implements basic operating system detection through network analysis.

NETWORKING CONCEPTS:
-------------------
1. TCP/IP Stack Fingerprinting:
   - Different OS implementations have unique TCP/IP behaviors
   - Variations in TTL, window size, flags, options
   - These "fingerprints" can identify the OS

2. Key Fingerprinting Techniques:
   a) TTL Analysis:
      - Linux: typically 64
      - Windows: typically 128
      - Cisco/Network devices: typically 255

   b) TCP Window Size:
      - Different defaults per OS
      - Windows often uses 65535 or 8192
      - Linux varies widely

   c) TCP Options:
      - Order and presence of options differs
      - MSS, window scaling, timestamps
      - Selective acknowledgment (SACK)

   d) Service Banner Analysis:
      - OS hints in service responses
      - "Ubuntu", "Windows", etc. in banners

3. Active vs Passive Fingerprinting:
   - Active: Send crafted packets, analyze responses
   - Passive: Observe natural traffic patterns
   - This implementation uses active techniques

LIMITATIONS:
- Requires open ports to analyze responses
- Firewalls/proxies may mask true OS
- Virtualization can confuse fingerprinting
- Less accurate than tools like nmap's -O flag
"""

import socket
import struct
import subprocess
import platform
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from datetime import datetime
from enum import Enum


class OSFamily(Enum):
    """Operating system family classifications."""
    LINUX = "Linux"
    WINDOWS = "Windows"
    MACOS = "macOS"
    BSD = "BSD"
    UNIX = "Unix"
    CISCO = "Cisco IOS"
    NETWORK_DEVICE = "Network Device"
    UNKNOWN = "Unknown"


@dataclass
class OSGuess:
    """
    Represents an OS fingerprinting guess.

    Attributes:
        os_family: General OS classification
        os_name: Specific OS name if known
        os_version: Version information
        confidence: Confidence level (0-100)
        evidence: List of evidence supporting the guess
    """
    os_family: OSFamily
    os_name: Optional[str] = None
    os_version: Optional[str] = None
    confidence: int = 0
    evidence: List[str] = field(default_factory=list)
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "os_family": self.os_family.value,
            "os_name": self.os_name,
            "os_version": self.os_version,
            "confidence": self.confidence,
            "evidence": self.evidence,
            "timestamp": self.timestamp.isoformat()
        }


# TTL-based OS identification
# Different operating systems use different default TTL values
TTL_SIGNATURES: Dict[range, Tuple[OSFamily, str]] = {
    range(1, 33): (OSFamily.NETWORK_DEVICE, "Network Device (low TTL)"),
    range(33, 65): (OSFamily.LINUX, "Linux/Unix"),
    range(65, 129): (OSFamily.WINDOWS, "Windows"),
    range(129, 256): (OSFamily.NETWORK_DEVICE, "Network Device/Cisco"),
}

# Banner-based OS detection patterns
# These patterns match common OS identifiers in service banners
BANNER_OS_PATTERNS: List[Tuple[str, OSFamily, str]] = [
    # Linux distributions
    (r"ubuntu", OSFamily.LINUX, "Ubuntu Linux"),
    (r"debian", OSFamily.LINUX, "Debian Linux"),
    (r"centos", OSFamily.LINUX, "CentOS Linux"),
    (r"red\s*hat|rhel", OSFamily.LINUX, "Red Hat Enterprise Linux"),
    (r"fedora", OSFamily.LINUX, "Fedora Linux"),
    (r"arch\s*linux", OSFamily.LINUX, "Arch Linux"),
    (r"alpine", OSFamily.LINUX, "Alpine Linux"),
    (r"amazon\s*linux", OSFamily.LINUX, "Amazon Linux"),
    (r"suse|opensuse", OSFamily.LINUX, "SUSE Linux"),

    # Windows
    (r"windows\s*server\s*2022", OSFamily.WINDOWS, "Windows Server 2022"),
    (r"windows\s*server\s*2019", OSFamily.WINDOWS, "Windows Server 2019"),
    (r"windows\s*server\s*2016", OSFamily.WINDOWS, "Windows Server 2016"),
    (r"windows\s*server\s*2012", OSFamily.WINDOWS, "Windows Server 2012"),
    (r"windows\s*10", OSFamily.WINDOWS, "Windows 10"),
    (r"windows\s*11", OSFamily.WINDOWS, "Windows 11"),
    (r"windows|win32|win64", OSFamily.WINDOWS, "Microsoft Windows"),
    (r"microsoft", OSFamily.WINDOWS, "Microsoft Windows"),

    # macOS
    (r"darwin|macos|mac\s*os\s*x", OSFamily.MACOS, "macOS"),
    (r"apple", OSFamily.MACOS, "macOS"),

    # BSD variants
    (r"freebsd", OSFamily.BSD, "FreeBSD"),
    (r"openbsd", OSFamily.BSD, "OpenBSD"),
    (r"netbsd", OSFamily.BSD, "NetBSD"),

    # Network devices
    (r"cisco\s*ios", OSFamily.CISCO, "Cisco IOS"),
    (r"cisco", OSFamily.CISCO, "Cisco"),
    (r"junos|juniper", OSFamily.NETWORK_DEVICE, "Juniper"),
    (r"mikrotik", OSFamily.NETWORK_DEVICE, "MikroTik RouterOS"),
    (r"pfsense", OSFamily.BSD, "pfSense"),

    # Generic Unix
    (r"unix|sunos|solaris", OSFamily.UNIX, "Unix"),
]

# SSH version string patterns for OS detection
SSH_OS_PATTERNS: List[Tuple[str, OSFamily, str]] = [
    (r"OpenSSH.*Ubuntu", OSFamily.LINUX, "Ubuntu Linux"),
    (r"OpenSSH.*Debian", OSFamily.LINUX, "Debian Linux"),
    (r"OpenSSH.*FreeBSD", OSFamily.BSD, "FreeBSD"),
    (r"OpenSSH.*\+.*FreeBSD", OSFamily.BSD, "FreeBSD"),
    (r"OpenSSH_for_Windows", OSFamily.WINDOWS, "Windows"),
    (r"OpenSSH.*Raspbian", OSFamily.LINUX, "Raspbian (Raspberry Pi)"),
]


class OSFingerprinter:
    """
    Operating system fingerprinting engine.

    This class uses multiple techniques to identify target OS:

    1. TTL Analysis:
       - Ping the target and examine returned TTL
       - Different OS families use different default TTLs
       - Quick but not definitive

    2. Banner Analysis:
       - Examine service banners for OS hints
       - SSH, FTP, SMTP often reveal OS info
       - More accurate when available

    3. TCP Behavior:
       - Analyze TCP options and behaviors
       - Window size, options order, etc.
       - Requires more complex analysis

    COMPARISON TO NMAP:
    Nmap's OS detection (-O flag) uses much more sophisticated
    techniques including:
    - Crafted probe packets
    - Large signature database
    - Statistical analysis

    This implementation is educational and provides basic detection.
    """

    def __init__(self, timeout: float = 2.0, verbose: bool = False):
        """
        Initialize the OS fingerprinter.

        Args:
            timeout: Timeout for network operations
            verbose: Enable detailed output
        """
        self.timeout = timeout
        self.verbose = verbose

    def _get_ttl(self, host: str) -> Optional[int]:
        """
        Get TTL from ping response.

        NETWORKING CONCEPT - TTL (Time To Live):
        - Counter decremented by each router
        - Prevents packets from looping forever
        - Starting value depends on OS:
          * Linux: 64
          * Windows: 128
          * Cisco/Solaris: 255

        We can estimate the original TTL and thus the OS
        by looking at the received TTL value.

        Args:
            host: Target hostname or IP

        Returns:
            TTL value or None if unavailable
        """
        try:
            # Platform-specific ping command
            if platform.system().lower() == "windows":
                cmd = ["ping", "-n", "1", "-w", "2000", host]
            else:
                cmd = ["ping", "-c", "1", "-W", "2", host]

            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=self.timeout + 1
            )

            if result.returncode == 0:
                # Parse TTL from output
                # Windows: "Reply from x.x.x.x: bytes=32 time=1ms TTL=128"
                # Linux: "64 bytes from x.x.x.x: icmp_seq=1 ttl=64 time=0.5 ms"
                ttl_match = re.search(
                    r'ttl[=:]?\s*(\d+)',
                    result.stdout,
                    re.IGNORECASE
                )
                if ttl_match:
                    return int(ttl_match.group(1))

        except subprocess.TimeoutExpired:
            pass
        except Exception as e:
            if self.verbose:
                print(f"[!] TTL detection error: {e}")

        return None

    def _analyze_ttl(self, ttl: int) -> Tuple[OSFamily, str, int]:
        """
        Analyze TTL value to guess OS.

        FINGERPRINTING LOGIC:
        We estimate the original TTL by rounding up to common values:
        - TTL 1-64 -> Original likely 64 (Linux)
        - TTL 65-128 -> Original likely 128 (Windows)
        - TTL 129-255 -> Original likely 255 (Network device)

        This accounts for hops reducing the TTL.

        Args:
            ttl: Observed TTL value

        Returns:
            Tuple of (os_family, description, confidence)
        """
        # Estimate original TTL
        if ttl <= 64:
            original_ttl = 64
            os_family = OSFamily.LINUX
            os_desc = "Linux/Unix (TTL ~64)"
            confidence = 60
        elif ttl <= 128:
            original_ttl = 128
            os_family = OSFamily.WINDOWS
            os_desc = "Windows (TTL ~128)"
            confidence = 60
        else:
            original_ttl = 255
            os_family = OSFamily.NETWORK_DEVICE
            os_desc = "Network Device/Cisco (TTL ~255)"
            confidence = 50

        # Adjust confidence based on how close to expected value
        hops = original_ttl - ttl
        if hops <= 5:
            confidence += 10  # Close to original, more confident
        elif hops > 20:
            confidence -= 10  # Many hops, less certain

        return os_family, os_desc, confidence

    def _analyze_banner(
        self,
        banner: str
    ) -> Optional[Tuple[OSFamily, str, int]]:
        """
        Analyze service banner for OS hints.

        Service banners often contain OS information:
        - SSH: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3"
        - HTTP: "Apache/2.4.41 (Ubuntu)"
        - FTP: "220 ProFTPD 1.3.5e Server (Debian)"

        Args:
            banner: Service banner string

        Returns:
            Tuple of (os_family, os_name, confidence) or None
        """
        if not banner:
            return None

        banner_lower = banner.lower()

        # Check against patterns
        for pattern, os_family, os_name in BANNER_OS_PATTERNS:
            if re.search(pattern, banner_lower):
                # Found a match
                confidence = 85
                return os_family, os_name, confidence

        # Check SSH-specific patterns
        for pattern, os_family, os_name in SSH_OS_PATTERNS:
            if re.search(pattern, banner, re.IGNORECASE):
                confidence = 90
                return os_family, os_name, confidence

        return None

    def _probe_port(self, host: str, port: int) -> Optional[str]:
        """
        Probe a port and return any banner.

        Args:
            host: Target hostname or IP
            port: Target port

        Returns:
            Banner string or None
        """
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # Some services need a prompt
            if port in [80, 8080]:
                sock.send(b"HEAD / HTTP/1.0\r\nHost: localhost\r\n\r\n")

            banner = sock.recv(1024)
            sock.close()

            if banner:
                return banner.decode('utf-8', errors='ignore')

        except Exception:
            pass

        return None

    def fingerprint(
        self,
        host: str,
        open_ports: Optional[List[int]] = None,
        banners: Optional[Dict[int, str]] = None
    ) -> OSGuess:
        """
        Perform OS fingerprinting on a target.

        This method combines multiple techniques:
        1. TTL analysis from ping
        2. Banner analysis from services
        3. Heuristics based on open ports

        Args:
            host: Target hostname or IP
            open_ports: List of known open ports
            banners: Dictionary of port -> banner

        Returns:
            OSGuess with fingerprinting results
        """
        evidence = []
        guesses: List[Tuple[OSFamily, str, int]] = []

        if self.verbose:
            print(f"[*] Fingerprinting {host}...")

        # 1. TTL Analysis
        ttl = self._get_ttl(host)
        if ttl:
            os_family, os_desc, confidence = self._analyze_ttl(ttl)
            guesses.append((os_family, os_desc, confidence))
            evidence.append(f"TTL={ttl} suggests {os_desc}")
            if self.verbose:
                print(f"[*] TTL: {ttl} -> {os_desc} ({confidence}%)")

        # 2. Banner Analysis
        if banners:
            for port, banner in banners.items():
                if banner:
                    result = self._analyze_banner(banner)
                    if result:
                        os_family, os_name, confidence = result
                        guesses.append((os_family, os_name, confidence))
                        evidence.append(
                            f"Port {port} banner indicates {os_name}"
                        )
                        if self.verbose:
                            print(f"[*] Banner on port {port}: {os_name}")

        # 3. Probe common ports if no banners provided
        if not banners and open_ports:
            for port in [22, 80, 21, 25]:  # SSH, HTTP, FTP, SMTP
                if port in open_ports:
                    banner = self._probe_port(host, port)
                    if banner:
                        result = self._analyze_banner(banner)
                        if result:
                            os_family, os_name, confidence = result
                            guesses.append((os_family, os_name, confidence))
                            evidence.append(
                                f"Port {port} banner indicates {os_name}"
                            )

        # 4. Port-based heuristics
        if open_ports:
            # Windows-specific ports
            windows_ports = {135, 139, 445, 3389, 5985}
            linux_ports = {22, 111, 2049}

            windows_count = len(set(open_ports) & windows_ports)
            linux_count = len(set(open_ports) & linux_ports)

            if windows_count >= 2:
                guesses.append(
                    (OSFamily.WINDOWS, "Windows (port profile)", 50)
                )
                evidence.append(
                    f"Windows-typical ports: {windows_count} matches"
                )

            if linux_count >= 1 and windows_count == 0:
                guesses.append(
                    (OSFamily.LINUX, "Linux (port profile)", 40)
                )
                evidence.append(
                    f"Linux-typical ports: {linux_count} matches"
                )

        # Consolidate guesses
        if not guesses:
            return OSGuess(
                os_family=OSFamily.UNKNOWN,
                confidence=0,
                evidence=["No fingerprinting data available"]
            )

        # Weight and combine guesses
        family_scores: Dict[OSFamily, Tuple[int, str]] = {}
        for os_family, os_name, confidence in guesses:
            if os_family in family_scores:
                old_conf, old_name = family_scores[os_family]
                # Take higher confidence and its name
                if confidence > old_conf:
                    family_scores[os_family] = (confidence, os_name)
                else:
                    # Boost confidence for multiple matches
                    family_scores[os_family] = (
                        min(old_conf + 10, 99),
                        old_name
                    )
            else:
                family_scores[os_family] = (confidence, os_name)

        # Get best guess
        best_family = max(
            family_scores,
            key=lambda f: family_scores[f][0]
        )
        best_confidence, best_name = family_scores[best_family]

        # Extract version if present
        version = None
        version_match = re.search(
            r'(\d+\.\d+|\d+)',
            best_name
        )
        if version_match:
            version = version_match.group(1)

        return OSGuess(
            os_family=best_family,
            os_name=best_name,
            os_version=version,
            confidence=best_confidence,
            evidence=evidence
        )


class TCPFingerprinter:
    """
    Advanced TCP stack fingerprinting.

    NETWORKING CONCEPT - TCP Stack Differences:
    Different OS implementations of TCP/IP have subtle differences:

    1. Window Size: Initial TCP window size varies
       - Windows: often 65535 or 8192
       - Linux: varies by version, often 5840 or 14600

    2. TCP Options: Order and presence of options
       - MSS (Maximum Segment Size)
       - Window Scale
       - Timestamp
       - SACK Permitted

    3. Behavior under error conditions
       - How RST packets are formatted
       - Response to unusual flag combinations

    This class provides more advanced analysis when raw socket
    access is available (requires root/admin privileges).

    NOTE: Full implementation would require raw sockets and
    is beyond the scope of this educational tool.
    """

    def __init__(self, verbose: bool = False):
        """Initialize TCP fingerprinter."""
        self.verbose = verbose

    def analyze_connection(
        self,
        host: str,
        port: int
    ) -> Dict[str, any]:
        """
        Analyze TCP connection characteristics.

        This performs analysis on a TCP connection to gather
        fingerprinting data. Full raw socket fingerprinting
        requires elevated privileges.

        Args:
            host: Target hostname or IP
            port: Open port to analyze

        Returns:
            Dictionary of TCP characteristics
        """
        characteristics = {}

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5.0)
            sock.connect((host, port))

            # Get socket options
            # Note: This is limited without raw socket access
            try:
                # Get local socket info
                local_addr = sock.getsockname()
                remote_addr = sock.getpeername()
                characteristics["local_address"] = local_addr
                characteristics["remote_address"] = remote_addr
            except:
                pass

            sock.close()

        except Exception as e:
            if self.verbose:
                print(f"[!] TCP analysis error: {e}")

        return characteristics


if __name__ == "__main__":
    # Example usage
    print("=" * 60)
    print("Orion Network Scanner - OS Fingerprinting Module")
    print("=" * 60)

    fingerprinter = OSFingerprinter(verbose=True)

    # Test on localhost
    print("\n[*] Fingerprinting localhost...")
    result = fingerprinter.fingerprint(
        "127.0.0.1",
        open_ports=[22, 80]
    )

    print(f"\n[*] Results:")
    print(f"    OS Family: {result.os_family.value}")
    print(f"    OS Name: {result.os_name}")
    print(f"    Confidence: {result.confidence}%")
    print(f"    Evidence:")
    for e in result.evidence:
        print(f"      - {e}")
