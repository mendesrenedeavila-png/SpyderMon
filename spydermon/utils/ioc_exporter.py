"""
IOC Exporter - Export indicators of compromise in MISP and OpenIOC formats
For sharing threat intelligence with security teams
"""

import json
import xml.etree.ElementTree as ET
from xml.dom import minidom
from datetime import datetime
from typing import Dict, Any, List, Optional
import uuid
import os


class IOCExporter:
    """
    Export IOCs in MISP and OpenIOC formats.
    
    MISP: Malware Information Sharing Platform (JSON format)
    OpenIOC: Open Indicators of Compromise (XML format)
    """
    
    def __init__(self, analysis_data: Dict[str, Any]):
        self.data = analysis_data
        self.file_info = analysis_data.get("file_info", {})
        self.network = analysis_data.get("network", {})
        self.strings = analysis_data.get("strings", [])
        self.warnings = analysis_data.get("warnings", [])
    
    def export_misp(self, output_path: str) -> str:
        """
        Export to MISP JSON format.
        Creates an event with attributes for all IOCs.
        """
        event = {
            "Event": {
                "info": f"Cage Analysis: {self.file_info.get('name', 'Unknown')}",
                "date": datetime.now().strftime("%Y-%m-%d"),
                "threat_level_id": "2",  # Medium
                "analysis": "2",  # Completed
                "distribution": "0",  # Your organization only
                "published": False,
                "Attribute": []
            }
        }
        
        attributes = event["Event"]["Attribute"]
        
        # File hashes
        if self.file_info.get("md5"):
            attributes.append({
                "type": "md5",
                "category": "Payload delivery",
                "value": self.file_info["md5"],
                "to_ids": True,
                "comment": f"MD5 of {self.file_info.get('name', 'sample')}"
            })
        
        if self.file_info.get("sha256"):
            attributes.append({
                "type": "sha256",
                "category": "Payload delivery",
                "value": self.file_info["sha256"],
                "to_ids": True,
                "comment": f"SHA256 of {self.file_info.get('name', 'sample')}"
            })
        
        if self.file_info.get("imphash"):
            attributes.append({
                "type": "imphash",
                "category": "Payload delivery",
                "value": self.file_info["imphash"],
                "to_ids": True,
                "comment": "Import hash"
            })
        
        # Filename
        if self.file_info.get("name"):
            attributes.append({
                "type": "filename",
                "category": "Payload delivery",
                "value": self.file_info["name"],
                "to_ids": True
            })
        
        # Network indicators
        connections = self.network.get("connections", [])
        for conn in connections:
            ip = conn.get("remote_ip", "")
            if ip and ip not in ("0.0.0.0", "127.0.0.1", "::1"):
                attributes.append({
                    "type": "ip-dst",
                    "category": "Network activity",
                    "value": ip,
                    "to_ids": True,
                    "comment": f"Port: {conn.get('remote_port', 'unknown')}"
                })
            
            hostname = conn.get("hostname", "")
            if hostname:
                attributes.append({
                    "type": "hostname",
                    "category": "Network activity",
                    "value": hostname,
                    "to_ids": True
                })
        
        # Suspicious strings (URLs, IPs, domains)
        import re
        url_pattern = re.compile(r'https?://[^\s<>"]+')
        ip_pattern = re.compile(r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b')
        domain_pattern = re.compile(r'\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}\b', re.I)
        
        for s in self.strings[:100]:  # Limit to first 100
            urls = url_pattern.findall(s)
            for url in urls:
                attributes.append({
                    "type": "url",
                    "category": "Network activity",
                    "value": url,
                    "to_ids": True
                })
            
            ips = ip_pattern.findall(s)
            for ip in ips:
                if ip not in ("0.0.0.0", "127.0.0.1"):
                    attributes.append({
                        "type": "ip-dst",
                        "category": "Network activity",
                        "value": ip,
                        "to_ids": True
                    })
        
        # Write to file
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(event, f, indent=2)
        
        return output_path
    
    def export_openioc(self, output_path: str) -> str:
        """
        Export to OpenIOC XML format.
        Creates an IOC document with all indicators.
        """
        # Create root element
        ioc = ET.Element("ioc")
        ioc.set("xmlns", "http://openioc.org/schemas/OpenIOC_1.1")
        ioc.set("id", str(uuid.uuid4()))
        ioc.set("last-modified", datetime.now().isoformat())
        
        # Metadata
        short_desc = ET.SubElement(ioc, "short_description")
        short_desc.text = f"Cage Analysis: {self.file_info.get('name', 'Unknown Sample')}"
        
        authored_by = ET.SubElement(ioc, "authored_by")
        authored_by.text = "Cage Process Monitor"
        
        authored_date = ET.SubElement(ioc, "authored_date")
        authored_date.text = datetime.now().isoformat()
        
        # Definition
        definition = ET.SubElement(ioc, "definition")
        
        # Indicator (OR container)
        indicator = ET.SubElement(definition, "Indicator")
        indicator.set("operator", "OR")
        
        # File hash indicators (AND container)
        if self.file_info.get("md5") or self.file_info.get("sha256"):
            file_indicator = ET.SubElement(indicator, "Indicator")
            file_indicator.set("operator", "AND")
            
            if self.file_info.get("md5"):
                item = ET.SubElement(file_indicator, "IndicatorItem")
                item.set("condition", "is")
                context = ET.SubElement(item, "Context")
                context.set("document", "FileItem")
                context.set("search", "FileItem/Md5sum")
                content = ET.SubElement(item, "Content")
                content.set("type", "md5")
                content.text = self.file_info["md5"]
            
            if self.file_info.get("sha256"):
                item = ET.SubElement(file_indicator, "IndicatorItem")
                item.set("condition", "is")
                context = ET.SubElement(item, "Context")
                context.set("document", "FileItem")
                context.set("search", "FileItem/Sha256sum")
                content = ET.SubElement(item, "Content")
                content.set("type", "sha256")
                content.text = self.file_info["sha256"]
        
        # Network indicators
        connections = self.network.get("connections", [])
        for conn in connections:
            ip = conn.get("remote_ip", "")
            if ip and ip not in ("0.0.0.0", "127.0.0.1", "::1"):
                item = ET.SubElement(indicator, "IndicatorItem")
                item.set("condition", "is")
                context = ET.SubElement(item, "Context")
                context.set("document", "Network")
                context.set("search", "Network/DestinationIP")
                content = ET.SubElement(item, "Content")
                content.set("type", "IP")
                content.text = ip
        
        # Pretty print and save
        xml_str = ET.tostring(ioc, encoding='unicode')
        dom = minidom.parseString(xml_str)
        pretty_xml = dom.toprettyxml(indent="  ")
        
        with open(output_path, 'w', encoding='utf-8') as f:
            f.write(pretty_xml)
        
        return output_path
    
    def export_stix(self, output_path: str) -> str:
        """
        Export to STIX 2.1 JSON format.
        Creates a bundle with indicators.
        """
        bundle = {
            "type": "bundle",
            "id": f"bundle--{uuid.uuid4()}",
            "objects": []
        }
        
        # Create malware object
        malware_id = f"malware--{uuid.uuid4()}"
        malware = {
            "type": "malware",
            "id": malware_id,
            "created": datetime.now().isoformat() + "Z",
            "modified": datetime.now().isoformat() + "Z",
            "name": self.file_info.get("name", "Unknown"),
            "malware_types": ["unknown"],
            "is_family": False
        }
        bundle["objects"].append(malware)
        
        # Create indicator for file hash
        if self.file_info.get("sha256"):
            indicator = {
                "type": "indicator",
                "id": f"indicator--{uuid.uuid4()}",
                "created": datetime.now().isoformat() + "Z",
                "modified": datetime.now().isoformat() + "Z",
                "name": f"File hash for {self.file_info.get('name', 'sample')}",
                "pattern": f"[file:hashes.'SHA-256' = '{self.file_info['sha256']}']",
                "pattern_type": "stix",
                "valid_from": datetime.now().isoformat() + "Z"
            }
            bundle["objects"].append(indicator)
        
        # Write to file
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(bundle, f, indent=2)
        
        return output_path


