"""
Service Detection Module
========================

This module implements advanced service detection and version identification.

NETWORKING CONCEPTS:
-------------------
1. Service Fingerprinting:
   - Identifying the specific application running on a port
   - Goes beyond banner grabbing with protocol-specific probes
   - Matches responses against known signatures

2. Protocol Handshakes:
   - Each protocol has unique initialization sequences
   - We can identify services by their response patterns
   - Even non-standard ports can run any service

3. Version Detection:
   - Critical for vulnerability assessment
   - Specific versions have known CVEs
   - Helps prioritize patching efforts

SECURITY VALUE:
- Accurate service identification for vulnerability scanning
- Detection of services on non-standard ports
- Identification of outdated/vulnerable versions
- Evidence gathering for security assessments
"""

import socket
import ssl
import re
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple
from datetime import datetime


@dataclass
class ServiceInfo:
    """
    Detailed information about an identified service.

    Attributes:
        port: Port number the service is running on
        protocol: Detected protocol (http, ssh, ftp, etc.)
        product: Product name if identified
        version: Version string if detected
        extra_info: Additional information gathered
        confidence: Confidence level (0-100)
        cpe: Common Platform Enumeration identifier
    """
    port: int
    protocol: str
    product: Optional[str] = None
    version: Optional[str] = None
    extra_info: Optional[str] = None
    confidence: int = 0
    cpe: Optional[str] = None
    banner: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "port": self.port,
            "protocol": self.protocol,
            "product": self.product,
            "version": self.version,
            "extra_info": self.extra_info,
            "confidence": self.confidence,
            "cpe": self.cpe,
            "banner": self.banner,
            "timestamp": self.timestamp.isoformat()
        }


# Service signature patterns for identification
# Format: (protocol_name, regex_pattern, product_extractor, version_extractor)
SERVICE_SIGNATURES: List[Tuple[str, str, Optional[str], Optional[str]]] = [
    # SSH - Secure Shell
    # Example: SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.1
    (
        "ssh",
        r"^SSH-[\d.]+-([\w\-_.]+)",
        r"SSH-[\d.]+-(\w+)",
        r"SSH-[\d.]+-\w+[_-]([\d.p]+)"
    ),

    # HTTP Server Headers
    # Example: Apache/2.4.41 (Ubuntu)
    (
        "http",
        r"^HTTP/[\d.]+\s+\d+|^Server:\s*",
        r"Server:\s*([\w\-/]+)",
        r"Server:\s*[\w\-]+/([\d.]+)"
    ),

    # FTP - File Transfer Protocol
    # Example: 220 ProFTPD 1.3.5e Server
    (
        "ftp",
        r"^220[ -]",
        r"220[ -][\w\s]*?(ProFTPD|vsftpd|FileZilla|Pure-FTPd|Microsoft FTP)",
        r"(ProFTPD|vsftpd|FileZilla|Pure-FTPd)[\s/]*([\d.]+)"
    ),

    # SMTP - Simple Mail Transfer Protocol
    # Example: 220 mail.example.com ESMTP Postfix
    (
        "smtp",
        r"^220[ -].*(?:SMTP|ESMTP|mail)",
        r"(Postfix|Exim|Sendmail|Microsoft SMTP)",
        r"(Postfix|Exim|Sendmail)[\s/]*([\d.]+)?"
    ),

    # MySQL Database
    # Example: 5.7.31-0ubuntu0.18.04.1
    (
        "mysql",
        r"^\x00.*mysql|^[\x05-\x09].*mysql",
        r"mysql",
        r"([\d.]+)"
    ),

    # PostgreSQL
    (
        "postgresql",
        r"^E.*PostgreSQL|FATAL.*PostgreSQL",
        r"PostgreSQL",
        r"PostgreSQL\s*([\d.]+)"
    ),

    # Redis
    # Example: -ERR wrong number of arguments
    (
        "redis",
        r"^[-+:].*redis|\$\d+\r\nredis",
        r"redis",
        r"redis_version:([\d.]+)"
    ),

    # MongoDB
    (
        "mongodb",
        r"ismaster|mongodb|It looks like you are trying to access MongoDB",
        r"MongoDB",
        None
    ),

    # IMAP
    (
        "imap",
        r"^\*\s*OK.*IMAP",
        r"(Dovecot|Cyrus|UW-IMAP|Courier)",
        r"([\d.]+)"
    ),

    # POP3
    (
        "pop3",
        r"^\+OK.*POP3|^\+OK\s+",
        r"(Dovecot|Cyrus|qpopper)",
        None
    ),

    # Telnet
    (
        "telnet",
        r"^\xff[\xfb-\xfe]|login:|Login:",
        None,
        None
    ),

    # VNC - Virtual Network Computing
    (
        "vnc",
        r"^RFB\s+[\d.]+",
        r"VNC",
        r"RFB\s+([\d.]+)"
    ),

    # SMB/CIFS
    (
        "smb",
        r"^\x00\x00\x00.*SMB|^\xffSMB",
        r"SMB",
        None
    ),

    # LDAP
    (
        "ldap",
        r"^0.*LDAP|^\x30",
        r"LDAP",
        None
    ),

    # RDP - Remote Desktop Protocol
    (
        "rdp",
        r"^\x03\x00\x00|NTLMSSP",
        r"RDP",
        None
    ),
]

# Protocol-specific probe payloads
# These are sent to elicit informative responses from services
SERVICE_PROBES: Dict[str, bytes] = {
    "http": b"GET / HTTP/1.1\r\nHost: localhost\r\nUser-Agent: Orion-Scanner/1.0\r\nAccept: */*\r\n\r\n",
    "http_head": b"HEAD / HTTP/1.0\r\n\r\n",
    "ftp": b"",  # FTP sends banner automatically
    "smtp": b"EHLO orion.scanner\r\n",
    "imap": b"",  # IMAP sends banner automatically
    "pop3": b"",  # POP3 sends banner automatically
    "ssh": b"",   # SSH sends banner automatically
    "mysql": b"",  # MySQL sends handshake
    "redis": b"INFO\r\n",
    "mongodb": b"",  # Just connect
    "vnc": b"",  # VNC sends version
    "telnet": b"",  # Telnet negotiates
}


class ServiceDetector:
    """
    Advanced service detection and fingerprinting engine.

    This class performs deep inspection of services to identify:
    1. The protocol/service type
    2. The specific product (Apache, nginx, OpenSSH, etc.)
    3. Version information
    4. Operating system hints

    TECHNIQUES USED:
    - Banner analysis: Parse initial service response
    - Protocol probing: Send protocol-specific requests
    - Pattern matching: Compare against known signatures
    - SSL/TLS inspection: Analyze certificate information
    """

    def __init__(
        self,
        timeout: float = 3.0,
        verbose: bool = False,
        ssl_check: bool = True
    ):
        """
        Initialize the service detector.

        Args:
            timeout: Socket timeout in seconds
            verbose: Enable detailed output
            ssl_check: Attempt SSL/TLS detection
        """
        self.timeout = timeout
        self.verbose = verbose
        self.ssl_check = ssl_check

    def _receive_banner(self, sock: socket.socket) -> Optional[str]:
        """
        Receive initial banner from service.

        Many services send identification information immediately
        upon connection. We read this passively first.
        """
        try:
            sock.settimeout(self.timeout)
            data = sock.recv(4096)
            if data:
                return data.decode('utf-8', errors='ignore')
        except socket.timeout:
            pass
        except Exception:
            pass
        return None

    def _send_probe(
        self,
        sock: socket.socket,
        probe: bytes
    ) -> Optional[str]:
        """
        Send a probe and receive response.

        NETWORKING CONCEPT:
        Active probing sends specific requests to elicit responses.
        Different protocols respond differently to various probes,
        allowing us to identify the service even on non-standard ports.
        """
        try:
            if probe:
                sock.send(probe)
            sock.settimeout(self.timeout)
            data = sock.recv(4096)
            if data:
                return data.decode('utf-8', errors='ignore')
        except socket.timeout:
            pass
        except Exception:
            pass
        return None

    def _match_signature(
        self,
        response: str
    ) -> Optional[Tuple[str, Optional[str], Optional[str], int]]:
        """
        Match response against known service signatures.

        Returns:
            Tuple of (protocol, product, version, confidence) or None
        """
        for proto, pattern, prod_pat, ver_pat in SERVICE_SIGNATURES:
            try:
                if re.search(pattern, response, re.IGNORECASE | re.MULTILINE):
                    # Found a match
                    product = None
                    version = None

                    # Extract product name
                    if prod_pat:
                        prod_match = re.search(
                            prod_pat, response, re.IGNORECASE
                        )
                        if prod_match:
                            product = prod_match.group(1)

                    # Extract version
                    if ver_pat:
                        ver_match = re.search(
                            ver_pat, response, re.IGNORECASE
                        )
                        if ver_match:
                            version = ver_match.group(1)

                    # Calculate confidence
                    confidence = 70
                    if product:
                        confidence += 15
                    if version:
                        confidence += 15

                    return (proto, product, version, confidence)

            except re.error:
                continue

        return None

    def _check_ssl(
        self,
        host: str,
        port: int
    ) -> Optional[Dict]:
        """
        Check for SSL/TLS and extract certificate information.

        SECURITY CONCEPT - SSL/TLS:
        - SSL (Secure Sockets Layer) / TLS (Transport Layer Security)
        - Provides encryption and authentication
        - Certificate contains identity information
        - Common on ports 443, 993, 995, 465, etc.

        Certificate information reveals:
        - Organization name
        - Common name (hostname)
        - Validity period
        - Certificate authority
        """
        if not self.ssl_check:
            return None

        try:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE

            with socket.create_connection(
                (host, port), timeout=self.timeout
            ) as sock:
                with context.wrap_socket(
                    sock, server_hostname=host
                ) as ssock:
                    cert = ssock.getpeercert(binary_form=False)
                    cipher = ssock.cipher()
                    version = ssock.version()

                    return {
                        "ssl_version": version,
                        "cipher": cipher[0] if cipher else None,
                        "certificate": cert
                    }

        except ssl.SSLError:
            # Not SSL or SSL error
            return None
        except Exception:
            return None

    def detect(self, host: str, port: int) -> ServiceInfo:
        """
        Perform service detection on a specific port.

        This is the main detection method. It:
        1. Connects to the service
        2. Receives any initial banner
        3. Sends protocol-specific probes
        4. Matches responses against signatures
        5. Checks for SSL/TLS
        6. Compiles comprehensive service info

        Args:
            host: Target hostname or IP
            port: Target port number

        Returns:
            ServiceInfo with detection results
        """
        protocol = "unknown"
        product = None
        version = None
        extra_info = None
        confidence = 0
        banner = None
        cpe = None

        try:
            # First, try to connect and get banner
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)
            sock.connect((host, port))

            # Receive initial banner (passive)
            banner = self._receive_banner(sock)

            # If we got a banner, try to identify
            if banner:
                match = self._match_signature(banner)
                if match:
                    protocol, product, version, confidence = match

            # If still unknown, try active probing
            if protocol == "unknown" or confidence < 70:
                sock.close()

                # Try HTTP probe
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(self.timeout)
                sock.connect((host, port))

                response = self._send_probe(sock, SERVICE_PROBES["http"])
                if response:
                    if "HTTP/" in response:
                        protocol = "http"
                        # Extract server header
                        server_match = re.search(
                            r'Server:\s*([^\r\n]+)',
                            response,
                            re.IGNORECASE
                        )
                        if server_match:
                            server = server_match.group(1)
                            # Parse server string
                            parts = server.split('/')
                            product = parts[0].strip()
                            if len(parts) > 1:
                                version = parts[1].split()[0]
                            confidence = 95
                            if not banner:
                                banner = response[:200]

            sock.close()

        except socket.timeout:
            pass
        except socket.error:
            pass
        except Exception as e:
            if self.verbose:
                print(f"[!] Service detection error on {host}:{port}: {e}")

        # Check for SSL/TLS
        ssl_info = self._check_ssl(host, port)
        if ssl_info:
            if protocol in ["unknown", "http"]:
                if port == 443 or port == 8443:
                    protocol = "https"
                else:
                    extra_info = f"SSL/TLS: {ssl_info.get('ssl_version', 'unknown')}"

            # SSL indicates secure variant
            if protocol == "http":
                protocol = "https"
            elif protocol == "smtp" and port in [465, 587]:
                protocol = "smtps"
            elif protocol == "imap" and port == 993:
                protocol = "imaps"
            elif protocol == "pop3" and port == 995:
                protocol = "pop3s"

        # Generate CPE if possible
        if product and version:
            # CPE format: cpe:/a:vendor:product:version
            vendor = product.lower().replace(' ', '_')
            prod_cpe = product.lower().replace(' ', '_')
            cpe = f"cpe:/a:{vendor}:{prod_cpe}:{version}"

        return ServiceInfo(
            port=port,
            protocol=protocol,
            product=product,
            version=version,
            extra_info=extra_info,
            confidence=confidence,
            cpe=cpe,
            banner=banner
        )

    def detect_multiple(
        self,
        host: str,
        ports: List[int]
    ) -> List[ServiceInfo]:
        """
        Detect services on multiple ports.

        Args:
            host: Target hostname or IP
            ports: List of ports to probe

        Returns:
            List of ServiceInfo objects
        """
        results = []

        for port in ports:
            if self.verbose:
                print(f"[*] Detecting service on {host}:{port}...")

            info = self.detect(host, port)
            results.append(info)

            if self.verbose and info.protocol != "unknown":
                prod_ver = ""
                if info.product:
                    prod_ver = f" ({info.product}"
                    if info.version:
                        prod_ver += f" {info.version}"
                    prod_ver += ")"
                print(f"[+] Port {port}: {info.protocol}{prod_ver}")

        return results


class BannerGrabber:
    """
    Simple banner grabbing utility.

    Banner grabbing is a fundamental reconnaissance technique:
    1. Connect to service
    2. Receive initial response
    3. Optionally send probe for more info
    4. Analyze response for version/product info

    This is less sophisticated than full service detection
    but faster and still useful for initial recon.
    """

    def __init__(self, timeout: float = 2.0, verbose: bool = False):
        """Initialize banner grabber."""
        self.timeout = timeout
        self.verbose = verbose

    def grab(self, host: str, port: int) -> Optional[str]:
        """
        Grab banner from a single port.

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
            if port in [80, 8080, 8000, 443]:
                sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
            elif port == 25:
                time.sleep(0.5)  # Wait for SMTP banner

            banner = sock.recv(1024)
            sock.close()

            if banner:
                return banner.decode('utf-8', errors='ignore').strip()

        except Exception as e:
            if self.verbose:
                print(f"[!] Banner grab failed on {host}:{port}: {e}")

        return None

    def grab_multiple(
        self,
        host: str,
        ports: List[int]
    ) -> Dict[int, Optional[str]]:
        """
        Grab banners from multiple ports.

        Returns:
            Dictionary mapping port to banner string
        """
        results = {}
        for port in ports:
            results[port] = self.grab(host, port)
        return results


if __name__ == "__main__":
    # Example usage
    print("=" * 60)
    print("Orion Network Scanner - Service Detection Module")
    print("=" * 60)

    detector = ServiceDetector(verbose=True)

    # Test on localhost
    print("\n[*] Testing service detection on localhost...")
    for port in [22, 80, 443]:
        info = detector.detect("127.0.0.1", port)
        print(f"\nPort {port}:")
        print(f"  Protocol: {info.protocol}")
        print(f"  Product: {info.product}")
        print(f"  Version: {info.version}")
        print(f"  Confidence: {info.confidence}%")
