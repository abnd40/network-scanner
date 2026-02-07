"""
Port Scanner Module
===================

This module implements TCP port scanning with multiple techniques.

NETWORKING CONCEPTS:
-------------------
1. TCP Ports:
   - 16-bit numbers (0-65535) identifying services on a host
   - Well-known ports: 0-1023 (require root to bind)
   - Registered ports: 1024-49151 (assigned by IANA)
   - Dynamic/Private ports: 49152-65535

2. Port States:
   - OPEN: Service is accepting connections
   - CLOSED: No service, but host responds (RST packet)
   - FILTERED: No response (firewall blocking)

3. TCP Connect Scan:
   - Completes full TCP three-way handshake
   - Most reliable, but easily logged
   - Doesn't require root privileges

4. Common Ports and Services:
   - 21: FTP (File Transfer Protocol)
   - 22: SSH (Secure Shell)
   - 23: Telnet (insecure remote access)
   - 25: SMTP (email)
   - 53: DNS (Domain Name System)
   - 80: HTTP (web)
   - 443: HTTPS (secure web)
   - 445: SMB (Windows file sharing)
   - 3306: MySQL
   - 3389: RDP (Remote Desktop)

SECURITY IMPLICATIONS:
- Open ports indicate potential attack surface
- Unexpected services may indicate compromise
- Port scanning can trigger security alerts
"""

import socket
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Dict, Optional, Tuple
from datetime import datetime
from enum import Enum


class PortState(Enum):
    """
    Enumeration of possible port states.

    NETWORKING CONCEPT:
    Port states reflect how the target responds to connection attempts:

    - OPEN: The port accepted the connection (SYN-ACK received)
    - CLOSED: The port rejected the connection (RST received)
    - FILTERED: No response received (likely firewall)
    """
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"


@dataclass
class PortResult:
    """
    Represents the result of scanning a single port.

    Attributes:
        port: The scanned port number
        state: Current state of the port
        service: Identified service name (if known)
        banner: Any banner/version info grabbed
        response_time: Time to complete the probe
    """
    port: int
    state: PortState
    service: Optional[str] = None
    banner: Optional[str] = None
    response_time: Optional[float] = None
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "port": self.port,
            "state": self.state.value,
            "service": self.service,
            "banner": self.banner,
            "response_time_ms": self.response_time,
            "timestamp": self.timestamp.isoformat()
        }


# Common ports to scan - curated list of high-value targets
# These are frequently running services that are useful for reconnaissance
COMMON_PORTS = [
    # Remote Access
    21,    # FTP - File Transfer Protocol
    22,    # SSH - Secure Shell
    23,    # Telnet - Insecure remote access
    3389,  # RDP - Remote Desktop Protocol

    # Web Services
    80,    # HTTP - Hypertext Transfer Protocol
    443,   # HTTPS - Secure HTTP
    8080,  # HTTP Alternate (common for proxies/dev)
    8443,  # HTTPS Alternate

    # Email
    25,    # SMTP - Simple Mail Transfer Protocol
    110,   # POP3 - Post Office Protocol
    143,   # IMAP - Internet Message Access Protocol
    465,   # SMTPS - Secure SMTP
    587,   # SMTP Submission
    993,   # IMAPS - Secure IMAP
    995,   # POP3S - Secure POP3

    # Database
    1433,  # MSSQL - Microsoft SQL Server
    1521,  # Oracle
    3306,  # MySQL
    5432,  # PostgreSQL
    6379,  # Redis
    27017, # MongoDB

    # File Sharing
    135,   # MSRPC - Microsoft RPC
    139,   # NetBIOS Session
    445,   # SMB - Server Message Block
    2049,  # NFS - Network File System

    # DNS
    53,    # DNS - Domain Name System

    # Network Services
    67,    # DHCP Server
    68,    # DHCP Client
    69,    # TFTP
    161,   # SNMP

    # Other Common
    389,   # LDAP
    636,   # LDAPS
    873,   # rsync
    5900,  # VNC
    8000,  # Common development
]

# Well-known service names mapped to port numbers
# Used for service identification when banner grabbing isn't available
PORT_SERVICES: Dict[int, str] = {
    20: "ftp-data",
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    67: "dhcp",
    68: "dhcp",
    69: "tftp",
    80: "http",
    110: "pop3",
    111: "rpcbind",
    119: "nntp",
    123: "ntp",
    135: "msrpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    143: "imap",
    161: "snmp",
    162: "snmptrap",
    179: "bgp",
    194: "irc",
    389: "ldap",
    443: "https",
    445: "microsoft-ds",
    465: "smtps",
    514: "syslog",
    515: "printer",
    520: "rip",
    521: "ripng",
    587: "submission",
    636: "ldaps",
    873: "rsync",
    993: "imaps",
    995: "pop3s",
    1080: "socks",
    1433: "mssql",
    1434: "mssql-m",
    1521: "oracle",
    1701: "l2tp",
    1723: "pptp",
    1812: "radius",
    1813: "radius-acct",
    2049: "nfs",
    2082: "cpanel",
    2083: "cpanel-ssl",
    2086: "whm",
    2087: "whm-ssl",
    2222: "ssh-alt",
    3128: "squid-http",
    3306: "mysql",
    3389: "ms-wbt-server",
    5432: "postgresql",
    5900: "vnc",
    5901: "vnc-1",
    5902: "vnc-2",
    6379: "redis",
    8000: "http-alt",
    8080: "http-proxy",
    8443: "https-alt",
    8888: "http-alt",
    9000: "cslistener",
    9090: "zeus-admin",
    9200: "elasticsearch",
    27017: "mongodb",
}


class PortScanner:
    """
    TCP port scanner with support for multiple scanning techniques.

    SCANNING TECHNIQUES:

    1. TCP Connect Scan (implemented):
       - Uses standard socket connect()
       - Completes full 3-way handshake
       - Pros: Reliable, no root needed
       - Cons: Easily logged, slower

    2. SYN Scan (requires raw sockets/root):
       - Sends SYN, waits for SYN-ACK
       - Never completes handshake ("half-open")
       - Pros: Stealthier, faster
       - Cons: Requires root privileges

    3. FIN/NULL/XMAS Scans (requires raw sockets):
       - Send unusual flag combinations
       - Rely on RFC 793 behavior
       - Used to evade some firewalls

    This implementation focuses on TCP Connect for portability.
    """

    def __init__(
        self,
        timeout: float = 1.0,
        max_threads: int = 100,
        rate_limit: float = 0.005,
        verbose: bool = False,
        grab_banners: bool = True
    ):
        """
        Initialize the port scanner.

        Args:
            timeout: Socket timeout in seconds
            max_threads: Maximum concurrent scanning threads
            rate_limit: Delay between connection attempts (seconds)
            verbose: Enable detailed output
            grab_banners: Attempt to grab service banners

        PERFORMANCE CONSIDERATIONS:
        - Higher thread count = faster scan, more resource usage
        - Lower timeout = faster scan, may miss slow services
        - Rate limiting prevents network congestion
        """
        self.timeout = timeout
        self.max_threads = max_threads
        self.rate_limit = rate_limit
        self.verbose = verbose
        self.grab_banners = grab_banners
        self._lock = threading.Lock()
        self._scan_count = 0

    def _tcp_connect_scan(self, host: str, port: int) -> PortResult:
        """
        Perform TCP connect scan on a single port.

        NETWORKING DEEP DIVE - TCP Connect Scan:

        1. We create a TCP socket (SOCK_STREAM)
        2. Set a timeout to avoid hanging on filtered ports
        3. Call connect() which initiates the 3-way handshake:
           - Our system sends SYN
           - If port open: receive SYN-ACK, send ACK
           - If port closed: receive RST

        The connect_ex() variant returns error codes instead of raising:
        - 0: Success (port is open)
        - 111 (ECONNREFUSED): Port closed, but host is up
        - 110 (ETIMEDOUT): No response (filtered or host down)

        Args:
            host: Target hostname or IP
            port: Target port number

        Returns:
            PortResult with state and timing information
        """
        start_time = time.time()
        banner = None

        try:
            # Create TCP socket
            # AF_INET = IPv4 addressing
            # SOCK_STREAM = TCP (reliable, ordered, connection-oriented)
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)

            # Set timeout to prevent indefinite blocking
            sock.settimeout(self.timeout)

            # Attempt connection - this performs the TCP handshake
            # connect_ex returns error code instead of raising exception
            result = sock.connect_ex((host, port))

            response_time = (time.time() - start_time) * 1000

            if result == 0:
                # Port is OPEN - connection succeeded
                state = PortState.OPEN

                # Attempt banner grab if enabled
                if self.grab_banners:
                    banner = self._grab_banner(sock, port)

            elif result == 111:  # ECONNREFUSED
                # Port is CLOSED - host sent RST
                state = PortState.CLOSED
            else:
                # Port is FILTERED - no response
                state = PortState.FILTERED

            sock.close()

        except socket.timeout:
            # Timeout indicates filtered port (no response)
            state = PortState.FILTERED
            response_time = self.timeout * 1000

        except socket.error as e:
            # Handle specific socket errors
            if e.errno == 111:  # Connection refused
                state = PortState.CLOSED
                response_time = (time.time() - start_time) * 1000
            else:
                state = PortState.FILTERED
                response_time = (time.time() - start_time) * 1000

        except Exception as e:
            if self.verbose:
                print(f"[!] Error scanning {host}:{port}: {e}")
            state = PortState.FILTERED
            response_time = (time.time() - start_time) * 1000

        # Look up well-known service name
        service = PORT_SERVICES.get(port)

        return PortResult(
            port=port,
            state=state,
            service=service,
            banner=banner,
            response_time=response_time
        )

    def _grab_banner(self, sock: socket.socket, port: int) -> Optional[str]:
        """
        Attempt to grab service banner from open port.

        NETWORKING CONCEPT - Banner Grabbing:

        Many services send an identification string upon connection.
        This "banner" often reveals:
        - Service name and version
        - Operating system information
        - Configuration details

        Examples:
        - SSH: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1"
        - SMTP: "220 mail.example.com ESMTP Postfix"
        - HTTP: Requires sending a request first

        This information is valuable for:
        - Identifying vulnerable versions
        - Understanding the target environment
        - Planning further attacks

        Args:
            sock: Connected socket
            port: Port number (for protocol-specific handling)

        Returns:
            Banner string or None if unavailable
        """
        try:
            sock.settimeout(2.0)

            # Some protocols require us to send first
            if port in [80, 8080, 8000, 8443, 443]:
                # HTTP - send minimal request
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port == 25 or port == 587:
                # SMTP - server sends banner first, then we can EHLO
                pass  # Just wait for banner
            elif port == 21:
                # FTP - server sends banner first
                pass

            # Receive response (banner)
            banner = sock.recv(1024)

            if banner:
                # Decode and clean up the banner
                try:
                    banner_str = banner.decode('utf-8', errors='ignore').strip()
                except:
                    banner_str = banner.decode('latin-1', errors='ignore').strip()

                # Truncate if too long
                if len(banner_str) > 200:
                    banner_str = banner_str[:200] + "..."

                # Remove null bytes and control characters
                banner_str = ''.join(
                    c for c in banner_str
                    if c.isprintable() or c in '\n\r\t'
                )

                return banner_str if banner_str else None

        except socket.timeout:
            pass
        except Exception as e:
            if self.verbose:
                print(f"[!] Banner grab error on port {port}: {e}")

        return None

    def _scan_port(self, host: str, port: int) -> PortResult:
        """
        Scan a single port with rate limiting.

        This wrapper applies rate limiting to be responsible:
        - Prevents overwhelming target network
        - Reduces detection by IDS/IPS systems
        - Avoids triggering rate-based protections
        """
        # Apply rate limiting
        with self._lock:
            self._scan_count += 1

        time.sleep(self.rate_limit)

        return self._tcp_connect_scan(host, port)

    def scan(
        self,
        host: str,
        ports: Optional[List[int]] = None,
        port_range: Optional[Tuple[int, int]] = None,
        callback: Optional[callable] = None
    ) -> List[PortResult]:
        """
        Perform port scan on target host.

        This is the main entry point for port scanning. It:
        1. Resolves the target hostname if necessary
        2. Determines which ports to scan
        3. Launches parallel scans using thread pool
        4. Collects and returns results

        Args:
            host: Target hostname or IP address
            ports: Specific list of ports to scan
            port_range: Tuple of (start_port, end_port)
            callback: Optional function called for each open port

        Returns:
            List of PortResult objects

        Example:
            >>> scanner = PortScanner(timeout=1.0)
            >>> results = scanner.scan("192.168.1.1", ports=COMMON_PORTS)
            >>> open_ports = [r for r in results if r.state == PortState.OPEN]
        """
        # Resolve hostname to IP if necessary
        try:
            ip = socket.gethostbyname(host)
        except socket.gaierror as e:
            raise ValueError(f"Could not resolve hostname: {host}") from e

        # Determine ports to scan
        if ports:
            scan_ports = ports
        elif port_range:
            scan_ports = list(range(port_range[0], port_range[1] + 1))
        else:
            scan_ports = COMMON_PORTS

        if self.verbose:
            print(f"[*] Starting port scan on {host} ({ip})")
            print(f"[*] Scanning {len(scan_ports)} ports")
            print(f"[*] Timeout: {self.timeout}s, Threads: {self.max_threads}")

        results = []

        # Use thread pool for parallel scanning
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            # Submit all scan tasks
            future_to_port = {
                executor.submit(self._scan_port, ip, port): port
                for port in scan_ports
            }

            # Collect results as they complete
            for future in as_completed(future_to_port):
                port = future_to_port[future]
                try:
                    result = future.result()
                    results.append(result)

                    # Call callback for open ports
                    if callback and result.state == PortState.OPEN:
                        callback(result)

                    # Verbose output for open ports
                    if self.verbose and result.state == PortState.OPEN:
                        service = result.service or "unknown"
                        print(f"[+] Port {result.port}/tcp OPEN ({service})")
                        if result.banner:
                            print(f"    Banner: {result.banner[:60]}...")

                except Exception as e:
                    if self.verbose:
                        print(f"[!] Error scanning port {port}: {e}")
                    results.append(PortResult(
                        port=port,
                        state=PortState.FILTERED
                    ))

        # Sort results by port number
        results.sort(key=lambda r: r.port)

        # Summary
        if self.verbose:
            open_count = sum(1 for r in results if r.state == PortState.OPEN)
            closed_count = sum(1 for r in results if r.state == PortState.CLOSED)
            filtered_count = sum(1 for r in results if r.state == PortState.FILTERED)
            print(f"\n[*] Scan complete:")
            print(f"    Open: {open_count}")
            print(f"    Closed: {closed_count}")
            print(f"    Filtered: {filtered_count}")

        return results

    def quick_scan(self, host: str) -> List[PortResult]:
        """
        Perform quick scan of most common ports.

        A curated list of the most commonly open and interesting ports.
        Good for initial reconnaissance.
        """
        quick_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445,
                      993, 995, 1433, 3306, 3389, 5432, 5900, 8080]
        return self.scan(host, ports=quick_ports)

    def full_scan(self, host: str) -> List[PortResult]:
        """
        Perform full scan of all 65535 ports.

        WARNING: This is slow and may trigger security alerts.
        Use responsibly and only on authorized targets.
        """
        return self.scan(host, port_range=(1, 65535))


if __name__ == "__main__":
    # Example usage and testing
    print("=" * 60)
    print("Orion Network Scanner - Port Scanner Module")
    print("=" * 60)

    scanner = PortScanner(verbose=True, timeout=1.0, grab_banners=True)

    # Scan localhost for testing
    print("\n[*] Scanning localhost...")
    results = scanner.scan("127.0.0.1", ports=[22, 80, 443, 8080, 3306])

    print("\n[*] Results:")
    for r in results:
        print(f"    Port {r.port}: {r.state.value}")
        if r.banner:
            print(f"        Banner: {r.banner}")
