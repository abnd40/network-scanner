# Orion Network Scanner

<div align="center">

```
   ____       _                 _____
  / __ \     (_)               / ____|
 | |  | |_ __ _  ___  _ __    | (___   ___ __ _ _ __  _ __   ___ _ __
 | |  | | '__| |/ _ \| '_ \    \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 | |__| | |  | | (_) | | | |   ____) | (_| (_| | | | | | | |  __/ |
  \____/|_|  |_|\___/|_| |_|  |_____/ \___\__,_|_| |_|_| |_|\___|_|
```

**A Professional Network Reconnaissance Tool**

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Security Tool](https://img.shields.io/badge/Category-Security-red.svg)](#)

</div>

---

## Overview

Orion is a comprehensive network scanning and reconnaissance tool built from the ground up using Python socket programming. Designed for security professionals and students, it demonstrates fundamental network security concepts while providing practical functionality for authorized security assessments.

This project showcases proficiency in:
- **Network Programming**: Low-level socket operations and TCP/IP protocol understanding
- **Concurrent Programming**: Multi-threaded scanning for performance optimization
- **Security Assessment**: Host discovery, port scanning, and service identification
- **Software Engineering**: Modular architecture, comprehensive documentation, and professional reporting

## Features

### Core Capabilities

| Feature | Description |
|---------|-------------|
| **Host Discovery** | ICMP ping sweep, TCP ping, and combined detection methods |
| **Port Scanning** | TCP connect scanning with configurable port ranges |
| **Service Detection** | Banner grabbing and protocol-specific service identification |
| **OS Fingerprinting** | TCP/IP stack analysis for operating system identification |
| **Reporting** | Professional output in JSON, CSV, and HTML formats |

### Technical Highlights

- **Pure Python Implementation**: Uses only standard library for core functionality
- **Rate Limiting**: Responsible scanning with configurable delays
- **Thread Pooling**: Efficient parallel scanning with controlled concurrency
- **CIDR Support**: Flexible target specification (single IP, ranges, subnets)
- **Extensible Architecture**: Modular design for easy enhancement

## Installation

### Prerequisites

- Python 3.8 or higher
- No external dependencies required for core functionality

### Setup

```bash
# Clone or navigate to the project
cd 04-network-scanner

# Verify Python version
python3 --version  # Should be 3.8+

# Make the scanner executable (optional)
chmod +x orion.py

# Run the scanner
python3 orion.py --help
```

### Optional Development Dependencies

```bash
# Install development tools for testing and linting
pip install -r requirements.txt
```

## Usage

### Basic Scanning

```bash
# Scan a single host with common ports
python3 orion.py -t 192.168.1.1 -p common

# Scan a network range
python3 orion.py -t 192.168.1.0/24 -p quick

# Scan specific ports
python3 orion.py -t 10.0.0.1 -p 22,80,443,8080

# Scan a port range
python3 orion.py -t target.example.com -p 1-1000
```

### Advanced Options

```bash
# Full scan with service detection and OS fingerprinting
python3 orion.py -t 192.168.1.100 -p common -sS -O -v

# Skip host discovery (assume host is up)
python3 orion.py -t 192.168.1.1 -p common --skip-ping

# Custom timeout and thread count for large scans
python3 orion.py -t 10.0.0.0/24 -p quick --timeout 2.0 --threads 200

# Use TCP ping instead of ICMP (useful when ICMP is blocked)
python3 orion.py -t 192.168.1.0/24 --host-discovery tcp
```

### Report Generation

```bash
# Generate all report formats
python3 orion.py -t 192.168.1.0/24 -p common -o scan_report

# Generate specific formats
python3 orion.py -t 192.168.1.1 -oJ results.json
python3 orion.py -t 192.168.1.1 -oC results.csv
python3 orion.py -t 192.168.1.1 -oH results.html

# Specify output directory
python3 orion.py -t 192.168.1.0/24 -o report --output-dir ./reports
```

### Command-Line Reference

```
usage: orion.py [-h] -t TARGET [-p PORTS] [--host-discovery {icmp,tcp,combined,skip}]
                [-sS] [-O] [--skip-ping] [--timeout TIMEOUT] [--threads THREADS]
                [--rate-limit RATE_LIMIT] [-o OUTPUT] [--output-dir OUTPUT_DIR]
                [-oJ OUTPUT_JSON] [-oC OUTPUT_CSV] [-oH OUTPUT_HTML] [-v] [-q]

Target Specification:
  -t, --target          Target IP, CIDR range, or hostname (required)

Scan Options:
  -p, --ports           Ports: common, quick, all, or specific (default: common)
  --host-discovery      Method: icmp, tcp, combined, skip (default: icmp)
  -sS, --service-scan   Enable service detection and banner grabbing
  -O, --os-detection    Enable OS fingerprinting
  --skip-ping           Skip host discovery, scan all targets

Performance:
  --timeout             Connection timeout in seconds (default: 1.0)
  --threads             Max concurrent threads (default: 100)
  --rate-limit          Delay between probes in seconds (default: 0.01)

Output:
  -o, --output          Base filename for reports (generates .json, .csv, .html)
  -oJ, -oC, -oH         Individual format output files
  -v, --verbose         Detailed output
  -q, --quiet           Minimal output
```

## Architecture

### Project Structure

```
04-network-scanner/
├── orion.py                 # Main CLI entry point
├── scanner/
│   ├── __init__.py         # Package initialization
│   ├── host_discovery.py   # ICMP/TCP host detection
│   ├── port_scanner.py     # TCP port scanning engine
│   ├── service_detection.py # Service fingerprinting
│   ├── os_fingerprint.py   # OS detection logic
│   └── reporter.py         # Multi-format report generation
├── requirements.txt        # Python dependencies
└── README.md              # This documentation
```

### Module Overview

#### Host Discovery (`host_discovery.py`)
Implements network host enumeration using:
- **ICMP Echo**: Standard ping using system utilities
- **TCP Ping**: Connection attempts to common ports
- **Combined**: Multi-method detection for reliability

#### Port Scanner (`port_scanner.py`)
TCP connect scanning with features:
- Parallel scanning via ThreadPoolExecutor
- Configurable timeout and rate limiting
- Support for custom port ranges and lists
- Banner grabbing during connection

#### Service Detection (`service_detection.py`)
Protocol identification through:
- Banner analysis with regex patterns
- Protocol-specific probes (HTTP, SSH, SMTP, etc.)
- SSL/TLS certificate inspection
- Confidence scoring for accuracy

#### OS Fingerprinting (`os_fingerprint.py`)
Operating system identification via:
- TTL analysis from ping responses
- Service banner OS hints
- Port profile heuristics
- TCP stack behavior analysis

#### Reporter (`reporter.py`)
Professional report generation:
- **JSON**: Machine-readable, API-friendly
- **CSV**: Spreadsheet-compatible analysis
- **HTML**: Executive-ready visual reports

## Scanning Techniques Explained

### TCP Connect Scan

The primary scanning method uses TCP's three-way handshake:

```
Client              Server
  |                   |
  |--- SYN --------->|   # Request connection
  |                   |
  |<-- SYN-ACK ------|   # Port open (or RST if closed)
  |                   |
  |--- ACK --------->|   # Complete handshake
  |                   |
```

**Port States:**
- **OPEN**: Full handshake completed (SYN-ACK received)
- **CLOSED**: RST packet received (host up, port closed)
- **FILTERED**: No response (firewall blocking)

### Banner Grabbing

Services often reveal information upon connection:

```python
# SSH Example
b'SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.3'

# HTTP Example
b'HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n'

# SMTP Example
b'220 mail.example.com ESMTP Postfix (Ubuntu)\r\n'
```

This information enables version detection and vulnerability assessment.

### OS Fingerprinting

Different operating systems exhibit unique TCP/IP behaviors:

| OS Family | Default TTL | Notable Characteristics |
|-----------|------------|-------------------------|
| Linux | 64 | Variable window size |
| Windows | 128 | Often uses window 65535 |
| Cisco/Network | 255 | High TTL, specific options |

## Comparison with Industry Tools

### vs. Nmap

| Feature | Orion | Nmap |
|---------|-------|------|
| TCP Connect Scan | Yes | Yes |
| SYN Scan | No (requires raw sockets) | Yes |
| Service Detection | Basic | Comprehensive |
| OS Detection | TTL/Banner-based | Advanced fingerprinting |
| Scripting | No | NSE Scripts |
| **Learning Value** | **High - Pure Python** | Lower - Complex C |

**Orion's Advantages:**
- Clear, educational codebase
- No external dependencies
- Easy to understand and extend
- Great for learning networking concepts

**Nmap's Advantages:**
- More scanning techniques
- Larger signature database
- Production-ready reliability
- Extensive script ecosystem

### Use Cases

**Use Orion for:**
- Learning network security concepts
- Understanding socket programming
- Small-scale authorized assessments
- Educational demonstrations

**Use Nmap for:**
- Production security assessments
- Enterprise network scanning
- Complex vulnerability detection
- Comprehensive audits

## Security Considerations

### Rate Limiting

Responsible scanning requires rate limiting to:
- Avoid network disruption
- Reduce detection likelihood
- Prevent denial of service

```python
# Configure conservative rate limiting
python3 orion.py -t target --rate-limit 0.1 --threads 10
```

### Evasion Awareness

This educational tool makes no attempt to evade detection:
- Full TCP connections are logged
- No packet fragmentation
- No timing randomization

For authorized testing, this transparency is appropriate.

## Legal Disclaimer

**IMPORTANT: READ BEFORE USE**

This tool is designed for **authorized security testing only**.

### Legal Requirements

Before scanning any network, you MUST:

1. **Obtain Written Authorization**: Have documented permission from the network owner
2. **Define Scope**: Know exactly what systems you are authorized to scan
3. **Understand Laws**: Be aware of applicable regulations in your jurisdiction

### Applicable Laws

Unauthorized network scanning may violate:

- **United States**: Computer Fraud and Abuse Act (CFAA), 18 U.S.C. Section 1030
- **United Kingdom**: Computer Misuse Act 1990
- **European Union**: Various national implementations of EU directives
- **Other Jurisdictions**: Similar computer crime statutes

### Consequences

Unauthorized scanning can result in:
- Criminal prosecution
- Civil liability and lawsuits
- Employment termination
- Academic disciplinary action
- Network access revocation

### Responsible Use

When performing authorized security assessments:

1. Document your authorization
2. Scan only in-scope systems
3. Use appropriate rate limiting
4. Handle discovered data confidentially
5. Report vulnerabilities responsibly

**By using this tool, you acknowledge that you understand these warnings and accept full responsibility for your actions.**

## Development

### Running Tests

```bash
# Install test dependencies
pip install pytest pytest-cov

# Run tests
pytest tests/ -v

# With coverage
pytest tests/ --cov=scanner --cov-report=html
```

### Code Quality

```bash
# Type checking
mypy scanner/

# Linting
flake8 scanner/
pylint scanner/
```

### Contributing

1. Fork the repository
2. Create a feature branch
3. Write tests for new functionality
4. Ensure all tests pass
5. Submit a pull request

## Technologies

- **Python 3.8+**: Core language
- **socket**: TCP/UDP network programming
- **threading**: Concurrent execution
- **ssl**: TLS/SSL inspection
- **ipaddress**: IP/CIDR handling
- **argparse**: CLI interface
- **dataclasses**: Data structures

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for details.

## Acknowledgments

- Educational concepts inspired by classic security tools
- TCP/IP networking fundamentals from RFC specifications
- Python socket programming documentation

---

<div align="center">

**Built for Security Education and Authorized Testing**

*Part of a Network Security Portfolio Project*

</div>
