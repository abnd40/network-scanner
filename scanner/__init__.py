"""
Orion Network Scanner
=====================

A professional-grade network reconnaissance tool for authorized security assessments.

This package provides comprehensive network scanning capabilities including:
- Host discovery via ICMP ping sweeps
- TCP port scanning with configurable techniques
- Service identification and banner grabbing
- Basic OS fingerprinting through TCP/IP stack analysis
- Multi-format reporting (JSON, CSV, HTML)

LEGAL NOTICE: This tool is intended for authorized security testing only.
Unauthorized network scanning may violate local, state, and federal laws.

Author: Network Security Portfolio Project
License: MIT
"""

__version__ = "1.0.0"
__author__ = "Security Research Portfolio"

from .host_discovery import HostDiscovery
from .port_scanner import PortScanner
from .service_detection import ServiceDetector
from .os_fingerprint import OSFingerprinter
from .reporter import ReportGenerator

__all__ = [
    "HostDiscovery",
    "PortScanner",
    "ServiceDetector",
    "OSFingerprinter",
    "ReportGenerator",
]
