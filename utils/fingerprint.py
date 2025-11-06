"""
Request Fingerprinting Utility
Creates comprehensive fingerprints for request analysis
"""
import hashlib
import json
from typing import Dict, Any
from datetime import datetime

class RequestFingerprinter:
    def __init__(self):
        self.fingerprint_components = [
            'ip_address', 'user_agent', 'headers', 'path', 'method'
        ]
    
    def create_fingerprint(self, ip_address: str, user_agent: str, 
                          headers: Dict, path: str = "/", method: str = "GET") -> Dict:
        isp_info = self.infer_isp_from_ip(ip_address)
        
        fingerprint_data = {
            'ip_address': ip_address,
            'user_agent': user_agent,
            'headers': self.normalize_headers(headers),
            'path': path,
            'method': method,
            'isp': isp_info
        }
        
        fingerprint_hash = self.generate_hash(fingerprint_data)
        
        return {
            **fingerprint_data,
            'fingerprint_hash': fingerprint_hash,
            'timestamp': self.get_current_timestamp()
        }
    
    def normalize_headers(self, headers: Dict) -> Dict:
        normalized = {}
        for key, value in headers.items():
            normalized[key.lower()] = str(value).lower()
        return normalized
    
    def generate_hash(self, data: Dict) -> str:
        data_str = json.dumps(data, sort_keys=True)
        return hashlib.sha256(data_str.encode()).hexdigest()[:16]
    
    def infer_isp_from_ip(self, ip_address: str) -> str:
        ip_parts = ip_address.split('.')
        if len(ip_parts) != 4:
            return "unknown"
        
        first_octet = int(ip_parts[0])
        second_octet = int(ip_parts[1])
        
        if first_octet == 192 and second_octet == 168:
            return "private_network"
        elif first_octet == 10:
            return "private_network"
        elif first_octet == 172 and 16 <= second_octet <= 31:
            return "private_network"
        elif first_octet == 100 and 64 <= second_octet <= 127:
            return "carrier_grade_nat"
        elif first_octet == 169 and second_octet == 254:
            return "link_local"
        
        datacenter_ranges = [
            (3, 0), (8, 0), (23, 0), (31, 0), (45, 0), (49, 0), 
            (52, 0), (54, 0), (63, 0), (64, 0), (65, 0), (66, 0),
            (67, 0), (68, 0), (69, 0), (70, 0), (71, 0), (72, 0),
            (73, 0), (74, 0), (75, 0), (76, 0), (96, 0), (97, 0),
            (98, 0), (99, 0), (104, 0), (107, 0), (108, 0), (135, 0),
            (136, 0), (137, 0), (138, 0), (139, 0), (140, 0), (142, 0),
            (143, 0), (144, 0), (146, 0), (147, 0), (148, 0), (149, 0),
            (152, 0), (155, 0), (156, 0), (158, 0), (159, 0), (160, 0),
            (161, 0), (162, 0), (164, 0), (165, 0), (166, 0), (167, 0),
            (168, 0), (169, 0), (170, 0), (172, 0), (173, 0), (174, 0),
            (184, 0), (192, 0), (198, 0), (199, 0), (203, 0), (204, 0),
            (205, 0), (206, 0), (207, 0), (208, 0), (209, 0), (216, 0)
        ]
        
        for range_start, range_end in datacenter_ranges:
            if first_octet == range_start and second_octet >= range_end:
                return "aws_cloud"
        
        return "unknown_residential"
    
    def get_current_timestamp(self) -> str:
        return datetime.now().isoformat()
    
    def compare_fingerprints(self, fp1: Dict, fp2: Dict) -> float:
        if fp1['fingerprint_hash'] == fp2['fingerprint_hash']:
            return 1.0
        
        similarities = []
        
        if fp1['ip_address'] == fp2['ip_address']:
            similarities.append(1.0)
        else:
            similarities.append(0.0)
        
        ua_similarity = self.calculate_string_similarity(
            fp1['user_agent'], fp2['user_agent']
        )
        similarities.append(ua_similarity)
        
        header_similarity = self.calculate_headers_similarity(
            fp1['headers'], fp2['headers']
        )
        similarities.append(header_similarity)
        
        return sum(similarities) / len(similarities)
    
    def calculate_string_similarity(self, str1: str, str2: str) -> float:
        if str1 == str2:
            return 1.0
        
        from difflib import SequenceMatcher
        return SequenceMatcher(None, str1, str2).ratio()
    
    def calculate_headers_similarity(self, headers1: Dict, headers2: Dict) -> float:
        if not headers1 and not headers2:
            return 1.0
        
        common_keys = set(headers1.keys()) & set(headers2.keys())
        if not common_keys:
            return 0.0
        
        similarities = []
        for key in common_keys:
            sim = self.calculate_string_similarity(headers1[key], headers2[key])
            similarities.append(sim)
        
        return sum(similarities) / len(similarities) if similarities else 0.0