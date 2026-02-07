"""
Report Generation Module
========================

This module generates professional security assessment reports in multiple formats.

OUTPUT FORMATS:
--------------
1. JSON: Machine-readable format for automation and further processing
2. CSV: Spreadsheet-compatible for data analysis
3. HTML: Professional visual report for presentations and documentation

SECURITY REPORTING BEST PRACTICES:
- Include clear executive summary
- Document methodology and scope
- List all findings with severity ratings
- Provide remediation recommendations
- Include timestamps and tool information
- Mark reports as confidential

REPORT STRUCTURE:
1. Header: Scan metadata (target, time, scanner info)
2. Summary: High-level statistics
3. Host Findings: Per-host detailed results
4. Recommendations: Security improvement suggestions
5. Appendix: Technical details and raw data
"""

import json
import csv
import os
from datetime import datetime
from dataclasses import dataclass
from typing import List, Dict, Any, Optional
from pathlib import Path

# Import our data types
from .host_discovery import HostResult
from .port_scanner import PortResult, PortState
from .service_detection import ServiceInfo
from .os_fingerprint import OSGuess


@dataclass
class ScanResult:
    """
    Complete scan result for a single host.

    This aggregates all scan data for a host including:
    - Host discovery status
    - Open ports
    - Service information
    - OS fingerprint
    """
    ip_address: str
    hostname: Optional[str] = None
    is_alive: bool = False
    response_time: Optional[float] = None
    ports: List[PortResult] = None
    services: List[ServiceInfo] = None
    os_guess: Optional[OSGuess] = None
    scan_time: datetime = None

    def __post_init__(self):
        if self.ports is None:
            self.ports = []
        if self.services is None:
            self.services = []
        if self.scan_time is None:
            self.scan_time = datetime.now()

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "ip_address": self.ip_address,
            "hostname": self.hostname,
            "is_alive": self.is_alive,
            "response_time_ms": self.response_time,
            "ports": [p.to_dict() for p in self.ports],
            "services": [s.to_dict() for s in self.services],
            "os_guess": self.os_guess.to_dict() if self.os_guess else None,
            "scan_time": self.scan_time.isoformat()
        }

    @property
    def open_ports(self) -> List[PortResult]:
        """Get list of open ports."""
        return [p for p in self.ports if p.state == PortState.OPEN]


@dataclass
class ScanReport:
    """
    Complete scan report containing all results.

    This is the top-level data structure for a complete scan,
    containing metadata, configuration, and all host results.
    """
    target: str
    start_time: datetime
    end_time: Optional[datetime] = None
    scanner_version: str = "1.0.0"
    scan_type: str = "comprehensive"
    hosts: List[ScanResult] = None
    options: Dict[str, Any] = None

    def __post_init__(self):
        if self.hosts is None:
            self.hosts = []
        if self.options is None:
            self.options = {}

    def to_dict(self) -> dict:
        """Convert to dictionary for serialization."""
        return {
            "metadata": {
                "target": self.target,
                "start_time": self.start_time.isoformat(),
                "end_time": self.end_time.isoformat() if self.end_time else None,
                "duration_seconds": (
                    (self.end_time - self.start_time).total_seconds()
                    if self.end_time else None
                ),
                "scanner_version": self.scanner_version,
                "scan_type": self.scan_type,
                "options": self.options
            },
            "summary": self.get_summary(),
            "hosts": [h.to_dict() for h in self.hosts]
        }

    def get_summary(self) -> dict:
        """Generate summary statistics."""
        alive_hosts = [h for h in self.hosts if h.is_alive]
        total_open_ports = sum(len(h.open_ports) for h in self.hosts)

        # Count services by type
        service_counts = {}
        for host in self.hosts:
            for svc in host.services:
                proto = svc.protocol
                service_counts[proto] = service_counts.get(proto, 0) + 1

        # Count OS types
        os_counts = {}
        for host in self.hosts:
            if host.os_guess:
                os_type = host.os_guess.os_family.value
                os_counts[os_type] = os_counts.get(os_type, 0) + 1

        return {
            "total_hosts_scanned": len(self.hosts),
            "hosts_alive": len(alive_hosts),
            "hosts_down": len(self.hosts) - len(alive_hosts),
            "total_open_ports": total_open_ports,
            "services_detected": service_counts,
            "os_distribution": os_counts
        }


class ReportGenerator:
    """
    Multi-format report generator for scan results.

    This class generates professional security assessment reports
    in various formats suitable for different audiences:

    - JSON: For automation, APIs, and further processing
    - CSV: For data analysis and spreadsheet import
    - HTML: For human-readable documentation and presentations

    USAGE:
        generator = ReportGenerator()
        generator.generate_json(report, "scan_results.json")
        generator.generate_csv(report, "scan_results.csv")
        generator.generate_html(report, "scan_report.html")
    """

    def __init__(self, verbose: bool = False):
        """Initialize report generator."""
        self.verbose = verbose

    def generate_json(
        self,
        report: ScanReport,
        output_path: str
    ) -> str:
        """
        Generate JSON report.

        JSON format is ideal for:
        - Parsing by other tools
        - API integrations
        - Database storage
        - Long-term archival

        Args:
            report: ScanReport object
            output_path: Path to output file

        Returns:
            Path to generated file
        """
        data = report.to_dict()

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)

        if self.verbose:
            print(f"[+] JSON report saved: {output_path}")

        return output_path

    def generate_csv(
        self,
        report: ScanReport,
        output_path: str
    ) -> str:
        """
        Generate CSV report.

        CSV format provides a flat structure suitable for:
        - Excel/spreadsheet analysis
        - Database import
        - Statistical analysis
        - Quick review of findings

        The CSV is structured with one row per port finding,
        with host information repeated for each port.

        Args:
            report: ScanReport object
            output_path: Path to output file

        Returns:
            Path to generated file
        """
        fieldnames = [
            'ip_address',
            'hostname',
            'is_alive',
            'response_time_ms',
            'port',
            'port_state',
            'service',
            'product',
            'version',
            'banner',
            'os_family',
            'os_name',
            'os_confidence',
            'scan_time'
        ]

        with open(output_path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()

            for host in report.hosts:
                # Base host data
                base_row = {
                    'ip_address': host.ip_address,
                    'hostname': host.hostname or '',
                    'is_alive': host.is_alive,
                    'response_time_ms': host.response_time or '',
                    'os_family': (
                        host.os_guess.os_family.value
                        if host.os_guess else ''
                    ),
                    'os_name': host.os_guess.os_name if host.os_guess else '',
                    'os_confidence': (
                        host.os_guess.confidence
                        if host.os_guess else ''
                    ),
                    'scan_time': host.scan_time.isoformat()
                }

                # If no ports, write host-only row
                if not host.ports:
                    row = {**base_row}
                    row.update({
                        'port': '',
                        'port_state': '',
                        'service': '',
                        'product': '',
                        'version': '',
                        'banner': ''
                    })
                    writer.writerow(row)
                else:
                    # Write row for each port
                    for port in host.ports:
                        # Find matching service info
                        service_info = next(
                            (s for s in host.services if s.port == port.port),
                            None
                        )

                        row = {**base_row}
                        row.update({
                            'port': port.port,
                            'port_state': port.state.value,
                            'service': port.service or '',
                            'product': (
                                service_info.product
                                if service_info else ''
                            ),
                            'version': (
                                service_info.version
                                if service_info else ''
                            ),
                            'banner': (port.banner or '')[:100]  # Truncate
                        })
                        writer.writerow(row)

        if self.verbose:
            print(f"[+] CSV report saved: {output_path}")

        return output_path

    def generate_html(
        self,
        report: ScanReport,
        output_path: str
    ) -> str:
        """
        Generate professional HTML report.

        HTML reports are designed for:
        - Executive presentations
        - Client deliverables
        - Documentation
        - Web-based viewing

        Features:
        - Professional styling
        - Collapsible sections
        - Summary dashboard
        - Detailed findings
        - Print-friendly layout

        Args:
            report: ScanReport object
            output_path: Path to output file

        Returns:
            Path to generated file
        """
        summary = report.get_summary()

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Network Scan Report - {report.target}</title>
    <style>
        :root {{
            --primary-color: #1a365d;
            --secondary-color: #2c5282;
            --accent-color: #3182ce;
            --success-color: #38a169;
            --warning-color: #d69e2e;
            --danger-color: #e53e3e;
            --light-bg: #f7fafc;
            --border-color: #e2e8f0;
        }}

        * {{
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }}

        body {{
            font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, 'Helvetica Neue', Arial, sans-serif;
            line-height: 1.6;
            color: #2d3748;
            background-color: #f7fafc;
        }}

        .container {{
            max-width: 1200px;
            margin: 0 auto;
            padding: 20px;
        }}

        header {{
            background: linear-gradient(135deg, var(--primary-color), var(--secondary-color));
            color: white;
            padding: 40px 20px;
            margin-bottom: 30px;
        }}

        header h1 {{
            font-size: 2.5rem;
            margin-bottom: 10px;
        }}

        header .subtitle {{
            opacity: 0.9;
            font-size: 1.1rem;
        }}

        .disclaimer {{
            background-color: #fff5f5;
            border-left: 4px solid var(--danger-color);
            padding: 15px 20px;
            margin-bottom: 30px;
            border-radius: 0 4px 4px 0;
        }}

        .disclaimer h3 {{
            color: var(--danger-color);
            margin-bottom: 5px;
        }}

        .summary-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}

        .summary-card {{
            background: white;
            padding: 25px;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            text-align: center;
        }}

        .summary-card .number {{
            font-size: 2.5rem;
            font-weight: bold;
            color: var(--primary-color);
        }}

        .summary-card .label {{
            color: #718096;
            font-size: 0.9rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        .summary-card.success .number {{
            color: var(--success-color);
        }}

        .summary-card.warning .number {{
            color: var(--warning-color);
        }}

        .section {{
            background: white;
            border-radius: 8px;
            box-shadow: 0 2px 4px rgba(0,0,0,0.1);
            margin-bottom: 30px;
            overflow: hidden;
        }}

        .section-header {{
            background: var(--light-bg);
            padding: 20px;
            border-bottom: 1px solid var(--border-color);
        }}

        .section-header h2 {{
            color: var(--primary-color);
            font-size: 1.3rem;
        }}

        .section-content {{
            padding: 20px;
        }}

        .host-card {{
            border: 1px solid var(--border-color);
            border-radius: 8px;
            margin-bottom: 20px;
            overflow: hidden;
        }}

        .host-header {{
            background: var(--light-bg);
            padding: 15px 20px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            cursor: pointer;
        }}

        .host-header:hover {{
            background: #edf2f7;
        }}

        .host-header h3 {{
            color: var(--primary-color);
            display: flex;
            align-items: center;
            gap: 10px;
        }}

        .status-badge {{
            display: inline-block;
            padding: 4px 12px;
            border-radius: 20px;
            font-size: 0.8rem;
            font-weight: 600;
        }}

        .status-badge.alive {{
            background: #c6f6d5;
            color: #22543d;
        }}

        .status-badge.down {{
            background: #fed7d7;
            color: #742a2a;
        }}

        .host-details {{
            padding: 20px;
            display: none;
        }}

        .host-details.active {{
            display: block;
        }}

        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}

        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid var(--border-color);
        }}

        th {{
            background: var(--light-bg);
            color: var(--primary-color);
            font-weight: 600;
            font-size: 0.85rem;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}

        tr:hover {{
            background: #f7fafc;
        }}

        .port-open {{
            color: var(--success-color);
            font-weight: 600;
        }}

        .port-closed {{
            color: var(--danger-color);
        }}

        .port-filtered {{
            color: var(--warning-color);
        }}

        .banner {{
            font-family: 'Courier New', monospace;
            font-size: 0.85rem;
            background: #f7fafc;
            padding: 8px;
            border-radius: 4px;
            max-width: 300px;
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }}

        .os-info {{
            display: flex;
            gap: 20px;
            padding: 15px;
            background: var(--light-bg);
            border-radius: 8px;
            margin-bottom: 15px;
        }}

        .os-info div {{
            flex: 1;
        }}

        .os-info label {{
            display: block;
            font-size: 0.8rem;
            color: #718096;
            text-transform: uppercase;
            margin-bottom: 5px;
        }}

        .os-info span {{
            font-weight: 600;
            color: var(--primary-color);
        }}

        .confidence-bar {{
            background: #e2e8f0;
            height: 8px;
            border-radius: 4px;
            overflow: hidden;
            margin-top: 5px;
        }}

        .confidence-bar .fill {{
            height: 100%;
            background: var(--accent-color);
            border-radius: 4px;
        }}

        footer {{
            text-align: center;
            padding: 30px;
            color: #718096;
            font-size: 0.9rem;
        }}

        .metadata {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 15px;
            margin-top: 15px;
        }}

        .metadata-item {{
            background: var(--light-bg);
            padding: 12px;
            border-radius: 4px;
        }}

        .metadata-item label {{
            display: block;
            font-size: 0.75rem;
            color: #718096;
            text-transform: uppercase;
            margin-bottom: 3px;
        }}

        @media print {{
            body {{
                background: white;
            }}

            .host-details {{
                display: block !important;
            }}

            .section {{
                break-inside: avoid;
            }}
        }}
    </style>
</head>
<body>
    <header>
        <div class="container">
            <h1>Network Scan Report</h1>
            <p class="subtitle">Target: {report.target} | Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        </div>
    </header>

    <div class="container">
        <div class="disclaimer">
            <h3>Confidential Security Assessment</h3>
            <p>This report contains sensitive security information. Handle according to your organization's data classification policies. Unauthorized disclosure is prohibited.</p>
        </div>

        <div class="summary-grid">
            <div class="summary-card">
                <div class="number">{summary['total_hosts_scanned']}</div>
                <div class="label">Hosts Scanned</div>
            </div>
            <div class="summary-card success">
                <div class="number">{summary['hosts_alive']}</div>
                <div class="label">Hosts Alive</div>
            </div>
            <div class="summary-card warning">
                <div class="number">{summary['total_open_ports']}</div>
                <div class="label">Open Ports</div>
            </div>
            <div class="summary-card">
                <div class="number">{len(summary.get('services_detected', {}))}</div>
                <div class="label">Service Types</div>
            </div>
        </div>

        <div class="section">
            <div class="section-header">
                <h2>Scan Metadata</h2>
            </div>
            <div class="section-content">
                <div class="metadata">
                    <div class="metadata-item">
                        <label>Start Time</label>
                        <span>{report.start_time.strftime('%Y-%m-%d %H:%M:%S')}</span>
                    </div>
                    <div class="metadata-item">
                        <label>End Time</label>
                        <span>{report.end_time.strftime('%Y-%m-%d %H:%M:%S') if report.end_time else 'N/A'}</span>
                    </div>
                    <div class="metadata-item">
                        <label>Scanner Version</label>
                        <span>Orion v{report.scanner_version}</span>
                    </div>
                    <div class="metadata-item">
                        <label>Scan Type</label>
                        <span>{report.scan_type.title()}</span>
                    </div>
                </div>
            </div>
        </div>

        <div class="section">
            <div class="section-header">
                <h2>Host Findings</h2>
            </div>
            <div class="section-content">
"""

        # Add host findings
        for host in report.hosts:
            status_class = "alive" if host.is_alive else "down"
            status_text = "Online" if host.is_alive else "Offline"

            html += f"""
                <div class="host-card">
                    <div class="host-header" onclick="toggleHost(this)">
                        <h3>
                            <span>{host.ip_address}</span>
                            {f'<small>({host.hostname})</small>' if host.hostname else ''}
                        </h3>
                        <span class="status-badge {status_class}">{status_text}</span>
                    </div>
                    <div class="host-details">
"""

            # OS information
            if host.os_guess:
                html += f"""
                        <div class="os-info">
                            <div>
                                <label>OS Family</label>
                                <span>{host.os_guess.os_family.value}</span>
                            </div>
                            <div>
                                <label>OS Name</label>
                                <span>{host.os_guess.os_name or 'Unknown'}</span>
                            </div>
                            <div>
                                <label>Confidence</label>
                                <span>{host.os_guess.confidence}%</span>
                                <div class="confidence-bar">
                                    <div class="fill" style="width: {host.os_guess.confidence}%"></div>
                                </div>
                            </div>
                        </div>
"""

            # Port table
            if host.ports:
                html += """
                        <table>
                            <thead>
                                <tr>
                                    <th>Port</th>
                                    <th>State</th>
                                    <th>Service</th>
                                    <th>Product</th>
                                    <th>Version</th>
                                    <th>Banner</th>
                                </tr>
                            </thead>
                            <tbody>
"""
                for port in host.ports:
                    state_class = f"port-{port.state.value}"
                    service_info = next(
                        (s for s in host.services if s.port == port.port),
                        None
                    )
                    banner = (port.banner or '')[:50]
                    if len(port.banner or '') > 50:
                        banner += '...'

                    html += f"""
                                <tr>
                                    <td>{port.port}</td>
                                    <td class="{state_class}">{port.state.value.upper()}</td>
                                    <td>{port.service or '-'}</td>
                                    <td>{service_info.product if service_info else '-'}</td>
                                    <td>{service_info.version if service_info else '-'}</td>
                                    <td class="banner">{banner or '-'}</td>
                                </tr>
"""

                html += """
                            </tbody>
                        </table>
"""
            else:
                html += """
                        <p style="color: #718096; padding: 20px; text-align: center;">No ports scanned or all ports filtered</p>
"""

            html += """
                    </div>
                </div>
"""

        html += f"""
            </div>
        </div>

        <div class="section">
            <div class="section-header">
                <h2>Recommendations</h2>
            </div>
            <div class="section-content">
                <ul style="padding-left: 20px;">
                    <li><strong>Review Open Ports:</strong> Ensure all open ports are necessary and properly secured.</li>
                    <li><strong>Update Services:</strong> Check detected service versions against known vulnerabilities.</li>
                    <li><strong>Implement Firewall Rules:</strong> Consider filtering unnecessary ports at the network level.</li>
                    <li><strong>Enable Logging:</strong> Ensure security events are being captured and monitored.</li>
                    <li><strong>Regular Scanning:</strong> Schedule periodic scans to detect configuration drift.</li>
                </ul>
            </div>
        </div>
    </div>

    <footer>
        <p>Generated by Orion Network Scanner v{report.scanner_version}</p>
        <p>This report is for authorized security assessment purposes only.</p>
    </footer>

    <script>
        function toggleHost(header) {{
            const details = header.nextElementSibling;
            details.classList.toggle('active');
        }}

        // Auto-expand all for print
        window.onbeforeprint = function() {{
            document.querySelectorAll('.host-details').forEach(el => {{
                el.classList.add('active');
            }});
        }};
    </script>
</body>
</html>
"""

        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(html)

        if self.verbose:
            print(f"[+] HTML report saved: {output_path}")

        return output_path

    def generate_all(
        self,
        report: ScanReport,
        output_dir: str,
        base_name: str = "scan_report"
    ) -> Dict[str, str]:
        """
        Generate all report formats.

        Convenience method to generate JSON, CSV, and HTML reports
        all at once in the specified directory.

        Args:
            report: ScanReport object
            output_dir: Directory to save reports
            base_name: Base filename for reports

        Returns:
            Dictionary mapping format to file path
        """
        os.makedirs(output_dir, exist_ok=True)

        paths = {}

        paths['json'] = self.generate_json(
            report,
            os.path.join(output_dir, f"{base_name}.json")
        )

        paths['csv'] = self.generate_csv(
            report,
            os.path.join(output_dir, f"{base_name}.csv")
        )

        paths['html'] = self.generate_html(
            report,
            os.path.join(output_dir, f"{base_name}.html")
        )

        return paths


if __name__ == "__main__":
    # Example usage with sample data
    print("=" * 60)
    print("Orion Network Scanner - Report Generator Module")
    print("=" * 60)

    # Create sample data
    from .port_scanner import PortState

    sample_report = ScanReport(
        target="192.168.1.0/24",
        start_time=datetime.now(),
        end_time=datetime.now(),
        hosts=[
            ScanResult(
                ip_address="192.168.1.1",
                hostname="router.local",
                is_alive=True,
                response_time=1.5,
                ports=[
                    PortResult(
                        port=80,
                        state=PortState.OPEN,
                        service="http",
                        banner="nginx/1.18.0"
                    ),
                    PortResult(
                        port=443,
                        state=PortState.OPEN,
                        service="https"
                    )
                ]
            )
        ]
    )

    generator = ReportGenerator(verbose=True)
    print("\n[*] Generating sample reports...")
    # generator.generate_all(sample_report, "./reports", "sample_scan")
    print("[*] Report generation test complete")
