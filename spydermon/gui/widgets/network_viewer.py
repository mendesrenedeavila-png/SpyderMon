"""
Network connections viewer widget for Cage - Enhanced NMAP-like features
Shows detailed network connections: IPs, ports, status, service detection
"""

from PyQt6.QtWidgets import (
    QWidget, QVBoxLayout, QHBoxLayout, QTableWidget, QTableWidgetItem,
    QPushButton, QLabel, QHeaderView, QFrame, QTextEdit, QSplitter,
    QTabWidget, QTreeWidget, QTreeWidgetItem
)
from PyQt6.QtCore import pyqtSignal, Qt, QTimer
from PyQt6.QtGui import QColor, QFont
from typing import List, Dict, Set
from collections import defaultdict
from datetime import datetime
import socket


# Extended port to service mapping (NMAP-like)
SERVICE_DATABASE = {
    # FTP/SSH/Telnet
    20: ("ftp-data", "File Transfer Protocol (Data)"),
    21: ("ftp", "File Transfer Protocol (Control)"),
    22: ("ssh", "Secure Shell"),
    23: ("telnet", "Telnet"),
    
    # Email
    25: ("smtp", "Simple Mail Transfer Protocol"),
    110: ("pop3", "Post Office Protocol v3"),
    143: ("imap", "Internet Message Access Protocol"),
    465: ("smtps", "SMTP over SSL"),
    587: ("submission", "SMTP Submission"),
    993: ("imaps", "IMAP over SSL"),
    995: ("pop3s", "POP3 over SSL"),
    
    # Web
    80: ("http", "Hypertext Transfer Protocol"),
    443: ("https", "HTTP over TLS/SSL"),
    8080: ("http-proxy", "HTTP Proxy"),
    8443: ("https-alt", "HTTPS Alternate"),
    
    # DNS/DHCP
    53: ("dns", "Domain Name System"),
    67: ("dhcp", "DHCP Server"),
    68: ("dhcp", "DHCP Client"),
    
    # File Sharing
    139: ("netbios-ssn", "NetBIOS Session"),
    445: ("microsoft-ds", "Microsoft Directory Services (SMB)"),
    
    # Database
    1433: ("mssql", "Microsoft SQL Server"),
    1521: ("oracle", "Oracle Database"),
    3306: ("mysql", "MySQL Database"),
    5432: ("postgresql", "PostgreSQL Database"),
    6379: ("redis", "Redis Key-Value Store"),
    27017: ("mongodb", "MongoDB NoSQL Database"),
    
    # Remote Access
    3389: ("ms-wbt-server", "Microsoft Remote Desktop"),
    5900: ("vnc", "Virtual Network Computing"),
    5901: ("vnc-1", "VNC Display 1"),
    
    # Other
    123: ("ntp", "Network Time Protocol"),
    161: ("snmp", "Simple Network Management Protocol"),
    389: ("ldap", "Lightweight Directory Access Protocol"),
    636: ("ldaps", "LDAP over SSL"),
    1194: ("openvpn", "OpenVPN"),
    
    # Messaging/Communication
    5222: ("xmpp-client", "XMPP Client"),
    5223: ("xmpp-client-ssl", "XMPP Client SSL"),
    6667: ("irc", "Internet Relay Chat"),
    
    # Cloud/API
    9200: ("elasticsearch", "Elasticsearch"),
    9300: ("elasticsearch-cluster", "Elasticsearch Cluster"),
}

CONNECTION_STATUS = {
    "ESTABLISHED": ("#4ec9b0", "ESTABLISHED", "Active connection"),
    "LISTEN": ("#569cd6", "LISTEN", "Waiting for connections"),
    "TIME_WAIT": ("#dcdcaa", "TIME_WAIT", "Waiting for timeout"),
    "CLOSE_WAIT": ("#ce9178", "CLOSE_WAIT", "Waiting for local close"),
    "SYN_SENT": ("#9b59b6", "SYN_SENT", "Sent SYN, waiting response"),
    "SYN_RECV": ("#9b59b6", "SYN_RECV", "Received SYN, sent SYN-ACK"),
    "FIN_WAIT1": ("#dcdcaa", "FIN_WAIT1", "Sent FIN, waiting ACK"),
    "FIN_WAIT2": ("#dcdcaa", "FIN_WAIT2", "Received FIN ACK"),
    "CLOSING": ("#ce9178", "CLOSING", "Both sides closing"),
    "LAST_ACK": ("#ce9178", "LAST_ACK", "Waiting for final ACK"),
    "NONE": ("#808080", "NONE", "No state"),
}


class NetworkViewer(QWidget):
    """Widget for viewing network connections - NMAP-like features."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self._connections = []
        self._connection_history = []
        self._unique_ips: Set[str] = set()
        self._ip_details: Dict[str, dict] = {}
        self._port_stats: Dict[int, int] = defaultdict(int)
        self._setup_ui()
    
    def _setup_ui(self):
        """Initialize the user interface."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        
        # Header with stats
        header = QFrame()
        header.setStyleSheet("""
            QFrame {
                background-color: #252526;
                border: 1px solid #3c3c3c;
                border-radius: 6px;
            }
        """)
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(12, 8, 12, 8)
        
        # Stats labels
        self.conn_label = QLabel("🔌 Connections: 0")
        self.conn_label.setStyleSheet("color: #569cd6; font-weight: 600;")
        header_layout.addWidget(self.conn_label)
        
        self.ip_label = QLabel("🌐 IPs: 0")
        self.ip_label.setStyleSheet("color: #4ec9b0; font-weight: 600;")
        header_layout.addWidget(self.ip_label)
        
        self.port_label = QLabel("🔓 Ports: 0")
        self.port_label.setStyleSheet("color: #dcdcaa; font-weight: 600;")
        header_layout.addWidget(self.port_label)
        
        header_layout.addStretch()
        
        # Clear button
        self.clear_btn = QPushButton("🗑 Clear")
        self.clear_btn.setFixedHeight(28)
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self.clear)
        self.clear_btn.setStyleSheet("""
            QPushButton {
                background-color: #333337;
                border: 1px solid #3c3c3c;
                border-radius: 4px;
                color: #808080;
                padding: 0 12px;
                font-size: 11px;
            }
            QPushButton:hover {
                background-color: #3c3c40;
                color: #d4d4d4;
            }
        """)
        header_layout.addWidget(self.clear_btn)
        
        layout.addWidget(header)
        
        # Tabs for different views
        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("""
            QTabWidget::pane {
                border: 1px solid #3c3c3c;
                border-radius: 6px;
                background-color: #1a1a1a;
            }
            QTabBar::tab {
                background-color: #252526;
                color: #808080;
                padding: 6px 16px;
                border-top-left-radius: 4px;
                border-top-right-radius: 4px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border-bottom: 2px solid #569cd6;
            }
        """)
        
        # Tab 1: Live connections table
        self.table = self._create_connections_table()
        self.tabs.addTab(self.table, "🔌 Active Connections")
        
        # Tab 2: Hosts discovered
        self.hosts_tree = self._create_hosts_tree()
        self.tabs.addTab(self.hosts_tree, "🖥 Hosts")
        
        # Tab 3: Service/Port analysis
        self.services_text = self._create_services_view()
        self.tabs.addTab(self.services_text, "🔍 Services")
        
        layout.addWidget(self.tabs, 1)
    
    def _create_connections_table(self) -> QTableWidget:
        """Create the connections table."""
        table = QTableWidget()
        table.setColumnCount(7)
        table.setHorizontalHeaderLabels([
            "Status", "Protocol", "Local IP:Port", "Remote IP:Port", "Service", "Description", "Time"
        ])
        
        table.setStyleSheet("""
            QTableWidget {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border: none;
                gridline-color: #2d2d30;
                font-size: 11px;
            }
            QTableWidget::item {
                padding: 4px 8px;
                border-bottom: 1px solid #2d2d30;
            }
            QTableWidget::item:selected {
                background-color: #264f78;
            }
            QHeaderView::section {
                background-color: #252526;
                color: #808080;
                padding: 6px 8px;
                border: none;
                border-bottom: 2px solid #569cd6;
                font-weight: 600;
                font-size: 11px;
            }
        """)
        
        header = table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(6, QHeaderView.ResizeMode.ResizeToContents)
        
        table.verticalHeader().setVisible(False)
        table.setAlternatingRowColors(True)
        table.setSelectionBehavior(QTableWidget.SelectionBehavior.SelectRows)
        
        return table
    
    def _create_hosts_tree(self) -> QTreeWidget:
        """Create the hosts discovery tree."""
        tree = QTreeWidget()
        tree.setHeaderLabels(["Host", "Ports", "Services", "First Connection"])
        tree.setStyleSheet("""
            QTreeWidget {
                background-color: #1a1a1a;
                color: #d4d4d4;
                border: none;
                font-size: 11px;
            }
            QTreeWidget::item {
                padding: 4px;
            }
            QTreeWidget::item:selected {
                background-color: #264f78;
            }
            QHeaderView::section {
                background-color: #252526;
                color: #808080;
                padding: 6px 8px;
                border: none;
                border-bottom: 2px solid #4ec9b0;
                font-weight: 600;
            }
        """)
        
        header = tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        
        return tree
    
    def _create_services_view(self) -> QTextEdit:
        """Create the services analysis view."""
        text = QTextEdit()
        text.setReadOnly(True)
        text.setFont(QFont("Cascadia Code", 10))
        text.setStyleSheet("""
            QTextEdit {
                background-color: #1a1a1a;
                color: #4ec9b0;
                border: none;
                padding: 8px;
            }
        """)
        text.setPlaceholderText("Service analysis will appear here...")
        return text
    
    def update_connections(self, connections: list):
        """Update with new connection data."""
        self._connections = connections
        timestamp = datetime.now().strftime("%H:%M:%S")
        
        # Update table
        self.table.setRowCount(len(connections))
        
        for row, conn in enumerate(connections):
            # Parse connection
            status = conn.status if hasattr(conn, 'status') else "NONE"
            laddr = conn.laddr if hasattr(conn, 'laddr') else None
            raddr = conn.raddr if hasattr(conn, 'raddr') else None
            
            local_addr = f"{laddr.ip}:{laddr.port}" if laddr else "-"
            remote_addr = f"{raddr.ip}:{raddr.port}" if raddr else "-"
            remote_ip = raddr.ip if raddr else None
            remote_port = raddr.port if raddr else 0
            local_port = laddr.port if laddr else 0
            
            # Track IPs and ports
            if remote_ip and remote_ip not in ("-", "0.0.0.0", "::"):
                self._unique_ips.add(remote_ip)
                if remote_ip not in self._ip_details:
                    self._ip_details[remote_ip] = {
                        "first_seen": timestamp,
                        "ports": set(),
                        "services": set()
                    }
                self._ip_details[remote_ip]["ports"].add(remote_port)
            
            self._port_stats[remote_port] += 1
            self._port_stats[local_port] += 1
            
            # Get service info
            service_name, service_desc = self._get_service_info(remote_port, local_port)
            if service_name != "-" and remote_ip in self._ip_details:
                self._ip_details[remote_ip]["services"].add(service_name)
            
            # Get protocol type (assuming TCP for now)
            protocol = "TCP"
            
            # Status with color
            status_color, status_text, status_desc = CONNECTION_STATUS.get(
                status, ("#808080", status, "Unknown")
            )
            
            # Populate table row
            status_item = QTableWidgetItem(status_text)
            status_item.setForeground(QColor(status_color))
            status_item.setToolTip(status_desc)
            self.table.setItem(row, 0, status_item)
            
            self.table.setItem(row, 1, QTableWidgetItem(protocol))
            self.table.setItem(row, 2, QTableWidgetItem(local_addr))
            
            remote_item = QTableWidgetItem(remote_addr)
            if remote_ip and remote_ip not in ("-", "0.0.0.0", "::"):
                remote_item.setForeground(QColor("#4ec9b0"))
            self.table.setItem(row, 3, remote_item)
            
            service_item = QTableWidgetItem(service_name)
            if service_name != "-":
                service_item.setForeground(QColor("#dcdcaa"))
            self.table.setItem(row, 4, service_item)
            
            self.table.setItem(row, 5, QTableWidgetItem(service_desc))
            self.table.setItem(row, 6, QTableWidgetItem(timestamp))
        
        # Update stats
        self.conn_label.setText(f"🔌 Connections: {len(connections)}")
        self.ip_label.setText(f"🌐 IPs: {len(self._unique_ips)}")
        unique_ports = len([p for p in self._port_stats if self._port_stats[p] > 0])
        self.port_label.setText(f"🔓 Ports: {unique_ports}")
        
        # Update hosts tree
        self._update_hosts_tree()
        
        # Update services analysis
        self._update_services_analysis()
    
    def _get_service_info(self, remote_port: int, local_port: int) -> tuple:
        """Get service name and description for a port."""
        # Check remote port first
        if remote_port in SERVICE_DATABASE:
            return SERVICE_DATABASE[remote_port]
        if local_port in SERVICE_DATABASE:
            return SERVICE_DATABASE[local_port]
        
        # Try system lookup
        try:
            if remote_port > 0:
                name = socket.getservbyport(remote_port)
                return (name, f"Port {remote_port}")
        except (OSError, socket.error):
            pass
        
        return ("-", "-")
    
    def _update_hosts_tree(self):
        """Update the hosts discovery tree."""
        self.hosts_tree.clear()
        
        for ip, details in sorted(self._ip_details.items()):
            ports_str = ", ".join(str(p) for p in sorted(details["ports"]))
            services_str = ", ".join(sorted(details["services"])) or "-"
            
            item = QTreeWidgetItem([
                ip,
                ports_str,
                services_str,
                details["first_seen"]
            ])
            
            # Color code by service count
            if len(details["services"]) > 3:
                item.setForeground(0, QColor("#ce9178"))  # Many services = interesting
            elif len(details["services"]) > 0:
                item.setForeground(0, QColor("#4ec9b0"))
            
            self.hosts_tree.addTopLevelItem(item)
    
    def _update_services_analysis(self):
        """Update the services analysis text."""
        lines = []
        lines.append("=" * 50)
        lines.append("NETWORK ANALYSIS - NMAP Style")
        lines.append("=" * 50)
        lines.append("")
        
        # Summary
        lines.append(f"Discovered hosts: {len(self._unique_ips)}")
        lines.append(f"Active connections: {len(self._connections)}")
        lines.append("")
        
        # Ports analysis
        lines.append("-" * 50)
        lines.append("MOST USED PORTS:")
        lines.append("-" * 50)
        
        sorted_ports = sorted(self._port_stats.items(), key=lambda x: x[1], reverse=True)[:10]
        for port, count in sorted_ports:
            if port > 0:
                service_name, service_desc = SERVICE_DATABASE.get(port, ("-", "Unknown"))
                lines.append(f"  {port}/tcp  {count:3d}x  {service_name:15s} {service_desc}")
        
        lines.append("")
        
        # Hosts details
        if self._ip_details:
            lines.append("-" * 50)
            lines.append("DISCOVERED HOSTS:")
            lines.append("-" * 50)
            
            for ip, details in sorted(self._ip_details.items()):
                lines.append(f"\nHost: {ip}")
                lines.append(f"  First connection: {details['first_seen']}")
                lines.append(f"  Ports: {', '.join(str(p) for p in sorted(details['ports']))}")
                if details["services"]:
                    lines.append(f"  Services: {', '.join(sorted(details['services']))}")
        
        self.services_text.setText("\n".join(lines))
    
    def clear(self):
        """Clear all data."""
        self.table.setRowCount(0)
        self.hosts_tree.clear()
        self.services_text.clear()
        
        self._connections = []
        self._connection_history = []
        self._unique_ips.clear()
        self._ip_details.clear()
        self._port_stats.clear()
        
        self.conn_label.setText("🔌 Connections: 0")
        self.ip_label.setText("🌐 IPs: 0")
        self.port_label.setText("🔓 Ports: 0")


