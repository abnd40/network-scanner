"""
Host Discovery Module
=====================

This module implements network host discovery using ICMP echo requests (ping sweeps).

NETWORKING CONCEPTS:
-------------------
1. ICMP (Internet Control Message Protocol):
   - Layer 3 protocol used for network diagnostics
   - Echo Request (Type 8) / Echo Reply (Type 0) used for ping
   - Helps determine if a host is alive without establishing a connection

2. Ping Sweep:
   - Systematic enumeration of IP addresses in a range
   - Sends ICMP echo requests to each potential host
   - Hosts that respond are considered "alive"

3. Subnet Notation (CIDR):
   - Example: 192.168.1.0/24 means 256 addresses (192.168.1.0-255)
   - The /24 indicates 24 bits for network, 8 bits for hosts
   - Allows efficient specification of IP ranges

DETECTION CONSIDERATIONS:
- Ping sweeps are easily detected by IDS/IPS systems
- Some hosts may block ICMP (firewall rules)
- Rate limiting helps avoid network disruption and detection
"""

import socket
import struct
import time
import os
import sys
import ipaddress
import subprocess
import platform
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import List, Optional, Generator
from datetime import datetime


@dataclass
class HostResult:
    """
    Represents the result of a host discovery probe.

    Attributes:
        ip_address: The target IP address
        is_alive: Whether the host responded
        response_time: Round-trip time in milliseconds (if alive)
        discovery_method: Method used to detect the host
        timestamp: When the discovery was performed
    """
    ip_address: str
    is_alive: bool
    response_time: Optional[float] = None
    discovery_method: str = "icmp"
    timestamp: datetime = field(default_factory=datetime.now)

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "ip_address": self.ip_address,
            "is_alive": self.is_alive,
            "response_time_ms": self.response_time,
            "discovery_method": self.discovery_method,
            "timestamp": self.timestamp.isoformat()
        }


class HostDiscovery:
    """
    Network host discovery using various techniques.

    This class implements multiple host discovery methods:
    1. ICMP Ping - Standard ping using system utilities
    2. TCP SYN Ping - Uses TCP handshake to detect hosts
    3. ARP Ping - Layer 2 discovery for local networks (requires root)

    Rate limiting is implemented to:
    - Avoid overwhelming the network
    - Reduce detection by security systems
    - Be a responsible network citizen
    """

    # Common ports for TCP ping fallback when ICMP is blocked
    TCP_PING_PORTS = [80, 443, 22, 21, 25, 445, 3389]

    def __init__(
        self,
        timeout: float = 1.0,
        max_threads: int = 50,
        rate_limit: float = 0.01,  # Delay between probes in seconds
        verbose: bool = False
    ):
        """
        Initialize the host discovery engine.

        Args:
            timeout: Seconds to wait for response (default: 1.0)
            max_threads: Maximum concurrent probes (default: 50)
            rate_limit: Delay between probes in seconds (default: 0.01)
            verbose: Enable detailed output (default: False)

        SECURITY NOTE:
        Lower timeouts may miss slow hosts, higher values slow the scan.
        Rate limiting is crucial for responsible scanning.
        """
        self.timeout = timeout
        self.max_threads = max_threads
        self.rate_limit = rate_limit
        self.verbose = verbose
        self._lock = threading.Lock()
        self._probe_count = 0

    def parse_target(self, target: str) -> Generator[str, None, None]:
        """
        Parse target specification into individual IP addresses.

        Supports multiple formats:
        - Single IP: 192.168.1.1
        - CIDR notation: 192.168.1.0/24
        - Range: 192.168.1.1-192.168.1.100
        - Comma-separated: 192.168.1.1,192.168.1.2

        NETWORKING CONCEPT:
        CIDR (Classless Inter-Domain Routing) notation allows flexible
        subnet specification. The number after / indicates how many bits
        are used for the network portion of the address.

        /24 = 256 hosts (Class C equivalent)
        /16 = 65,536 hosts (Class B equivalent)
        /8 = 16,777,216 hosts (Class A equivalent)

        Yields:
            Individual IP addresses as strings
        """
        # Handle comma-separated targets
        if ',' in target:
            for t in target.split(','):
                yield from self.parse_target(t.strip())
            return

        # Handle IP range (e.g., 192.168.1.1-192.168.1.100)
        if '-' in target and '/' not in target:
            try:
                start_ip, end_ip = target.split('-')
                # Handle shorthand notation like 192.168.1.1-100
                if '.' not in end_ip:
                    base = '.'.join(start_ip.split('.')[:-1])
                    end_ip = f"{base}.{end_ip}"

                start = ipaddress.IPv4Address(start_ip.strip())
                end = ipaddress.IPv4Address(end_ip.strip())

                current = start
                while current <= end:
                    yield str(current)
                    current += 1
                return
            except Exception as e:
                raise ValueError(f"Invalid IP range: {target}") from e

        # Handle CIDR notation or single IP
        try:
            network = ipaddress.ip_network(target, strict=False)
            for ip in network.hosts():
                yield str(ip)
        except ValueError:
            # Try as single IP
            try:
                ip = ipaddress.ip_address(target)
                yield str(ip)
            except ValueError:
                raise ValueError(f"Invalid target specification: {target}")

    def _icmp_ping(self, ip: str) -> HostResult:
        """
        Perform ICMP ping using system ping command.

        IMPLEMENTATION NOTE:
        We use the system ping command rather than raw sockets because:
        1. Raw ICMP sockets require root/admin privileges
        2. System ping is more reliable across platforms
        3. It handles ICMP properly without low-level packet crafting

        The downside is slightly higher overhead per probe.

        Args:
            ip: Target IP address

        Returns:
            HostResult with discovery status
        """
        start_time = time.time()

        # Determine ping command based on platform
        # -n for count on Windows, -c on Unix
        # -W/-w for timeout
        if platform.system().lower() == "windows":
            cmd = ["ping", "-n", "1", "-w", str(int(self.timeout * 1000)), ip]
        else:
            cmd = ["ping", "-c", "1", "-W", str(int(self.timeout)), ip]

        try:
            # Run ping command, suppress output
            result = subprocess.run(
                cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=self.timeout + 1
            )

            response_time = (time.time() - start_time) * 1000  # Convert to ms
            is_alive = result.returncode == 0

            return HostResult(
                ip_address=ip,
                is_alive=is_alive,
                response_time=response_time if is_alive else None,
                discovery_method="icmp"
            )

        except subprocess.TimeoutExpired:
            return HostResult(
                ip_address=ip,
                is_alive=False,
                discovery_method="icmp"
            )
        except Exception as e:
            if self.verbose:
                print(f"[!] ICMP ping error for {ip}: {e}")
            return HostResult(
                ip_address=ip,
                is_alive=False,
                discovery_method="icmp"
            )

    def _tcp_ping(self, ip: str, port: int = 80) -> HostResult:
        """
        Perform TCP ping by attempting to connect to a port.

        NETWORKING CONCEPT - TCP Three-Way Handshake:
        1. SYN: Client sends synchronization request
        2. SYN-ACK: Server acknowledges and synchronizes
        3. ACK: Client acknowledges, connection established

        For host discovery, we only care if we get a response (SYN-ACK or RST).
        Both indicate the host is alive, even if the port is closed.

        A closed port returns RST (reset), which still proves host is up.
        No response typically means host is down or filtered.

        Args:
            ip: Target IP address
            port: TCP port to probe (default: 80)

        Returns:
            HostResult with discovery status
        """
        start_time = time.time()

        try:
            # Create TCP socket
            # AF_INET = IPv4, SOCK_STREAM = TCP
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(self.timeout)

            # Attempt connection
            # This initiates the TCP three-way handshake
            result = sock.connect_ex((ip, port))

            response_time = (time.time() - start_time) * 1000

            # Result codes:
            # 0 = Success (port open, host alive)
            # 111 = Connection refused (port closed, but host alive!)
            # Other = Typically means host unreachable
            is_alive = result in [0, 111]  # Success or connection refused

            sock.close()

            return HostResult(
                ip_address=ip,
                is_alive=is_alive,
                response_time=response_time if is_alive else None,
                discovery_method=f"tcp:{port}"
            )

        except socket.timeout:
            return HostResult(
                ip_address=ip,
                is_alive=False,
                discovery_method=f"tcp:{port}"
            )
        except socket.error as e:
            # Connection refused actually means host is alive!
            if e.errno == 111:  # ECONNREFUSED
                response_time = (time.time() - start_time) * 1000
                return HostResult(
                    ip_address=ip,
                    is_alive=True,
                    response_time=response_time,
                    discovery_method=f"tcp:{port}"
                )
            return HostResult(
                ip_address=ip,
                is_alive=False,
                discovery_method=f"tcp:{port}"
            )
        except Exception as e:
            if self.verbose:
                print(f"[!] TCP ping error for {ip}:{port}: {e}")
            return HostResult(
                ip_address=ip,
                is_alive=False,
                discovery_method=f"tcp:{port}"
            )

    def _combined_ping(self, ip: str) -> HostResult:
        """
        Perform combined discovery using multiple methods.

        STRATEGY:
        1. Try ICMP ping first (fastest, most common)
        2. If ICMP fails, try TCP ping on common ports
        3. If any method succeeds, host is considered alive

        This approach handles cases where:
        - ICMP is blocked by firewall
        - Only specific ports are accessible
        - Host has restrictive security policies
        """
        # Try ICMP first
        result = self._icmp_ping(ip)
        if result.is_alive:
            return result

        # Fall back to TCP ping on common ports
        for port in self.TCP_PING_PORTS[:3]:  # Try first 3 ports
            result = self._tcp_ping(ip, port)
            if result.is_alive:
                return result

        return HostResult(
            ip_address=ip,
            is_alive=False,
            discovery_method="combined"
        )

    def _probe_host(self, ip: str, method: str = "icmp") -> HostResult:
        """
        Probe a single host with rate limiting.

        This wrapper applies rate limiting between probes to:
        1. Avoid network congestion
        2. Reduce likelihood of triggering IDS/IPS
        3. Be respectful of network resources
        """
        # Apply rate limiting
        with self._lock:
            self._probe_count += 1

        time.sleep(self.rate_limit)

        if method == "icmp":
            return self._icmp_ping(ip)
        elif method == "tcp":
            return self._tcp_ping(ip)
        elif method == "combined":
            return self._combined_ping(ip)
        else:
            raise ValueError(f"Unknown discovery method: {method}")

    def discover(
        self,
        target: str,
        method: str = "icmp",
        callback: Optional[callable] = None
    ) -> List[HostResult]:
        """
        Perform host discovery on a target range.

        This is the main entry point for host discovery. It:
        1. Parses the target specification
        2. Launches parallel probes with thread pool
        3. Collects and returns results

        Args:
            target: Target specification (IP, CIDR, range)
            method: Discovery method (icmp, tcp, combined)
            callback: Optional function called for each discovered host

        Returns:
            List of HostResult objects

        Example:
            >>> discovery = HostDiscovery(timeout=1.0)
            >>> results = discovery.discover("192.168.1.0/24")
            >>> alive_hosts = [r for r in results if r.is_alive]
        """
        results = []
        targets = list(self.parse_target(target))

        if self.verbose:
            print(f"[*] Starting host discovery on {len(targets)} targets")
            print(f"[*] Method: {method}, Timeout: {self.timeout}s")
            print(f"[*] Threads: {self.max_threads}, Rate limit: {self.rate_limit}s")

        # Use thread pool for parallel scanning
        # ThreadPoolExecutor manages thread lifecycle efficiently
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            # Submit all probe tasks
            future_to_ip = {
                executor.submit(self._probe_host, ip, method): ip
                for ip in targets
            }

            # Collect results as they complete
            for future in as_completed(future_to_ip):
                ip = future_to_ip[future]
                try:
                    result = future.result()
                    results.append(result)

                    # Call callback if provided (for real-time updates)
                    if callback and result.is_alive:
                        callback(result)

                    if self.verbose and result.is_alive:
                        print(f"[+] Host discovered: {result.ip_address} "
                              f"({result.response_time:.2f}ms)")

                except Exception as e:
                    if self.verbose:
                        print(f"[!] Error probing {ip}: {e}")
                    results.append(HostResult(
                        ip_address=ip,
                        is_alive=False,
                        discovery_method=method
                    ))

        # Sort results by IP address for consistent output
        results.sort(key=lambda r: ipaddress.ip_address(r.ip_address))

        alive_count = sum(1 for r in results if r.is_alive)
        if self.verbose:
            print(f"[*] Discovery complete: {alive_count}/{len(results)} hosts alive")

        return results

    def get_local_network(self) -> Optional[str]:
        """
        Attempt to determine the local network in CIDR notation.

        NETWORKING CONCEPT:
        This uses a UDP socket trick - creating a socket to an external
        address (doesn't actually connect) reveals our local IP.
        From there, we assume a /24 network (common for home/office).

        Returns:
            Local network in CIDR notation (e.g., "192.168.1.0/24")
            or None if detection fails
        """
        try:
            # Create UDP socket (doesn't actually send data)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            # Connect to external address (no actual connection for UDP)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()

            # Assume /24 network (common case)
            # This is a simplification - real implementation would
            # query network interfaces for actual subnet mask
            octets = local_ip.split('.')
            network = f"{octets[0]}.{octets[1]}.{octets[2]}.0/24"

            return network

        except Exception:
            return None


if __name__ == "__main__":
    # Example usage and testing
    print("=" * 60)
    print("Orion Network Scanner - Host Discovery Module")
    print("=" * 60)

    discovery = HostDiscovery(verbose=True, timeout=1.0, rate_limit=0.01)

    # Detect local network
    local_net = discovery.get_local_network()
    if local_net:
        print(f"\n[*] Detected local network: {local_net}")

    # Example: Scan localhost only for testing
    print("\n[*] Testing with localhost...")
    results = discovery.discover("127.0.0.1", method="combined")

    for r in results:
        status = "ALIVE" if r.is_alive else "DOWN"
        print(f"    {r.ip_address}: {status}")
