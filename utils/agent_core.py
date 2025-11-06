"""
Autonomous Defense Agent Core
Semantic reasoning engine for bot and anomaly detection with LLM integration
"""
import json
import re
import os
from datetime import datetime, timedelta
from typing import Dict, List, Tuple, Optional
import numpy as np

from utils.llm_integration import HybridReasoningAgent

class DefenseAgent:
    def __init__(self, llm_endpoint: Optional[str] = None):
        self.knowledge_file = "memory/knowledge.json"
        self.logs_file = "memory/logs.json"
        self.hybrid_agent = HybridReasoningAgent(llm_endpoint)
        self.llm_enabled = self.hybrid_agent.enhancement_enabled
        self.initialize_knowledge_base()
        
        self.isp_patterns = {
            "datacenter": [
                r".*cloud.*", r".*hosting.*", r".*server.*", r".*data.center.*",
                r".*dc.*", r".*colo.*", r".*aws.*", r".*google.*", r".*azure.*",
                r".*digitalocean.*", r".*linode.*", r".*vultr.*", r".*ovh.*",
                r".*hetzner.*", r".*leaseweb.*", r".*internap.*"
            ],
            "vpn_proxy": [
                r".*vpn.*", r".*proxy.*", r".*expressvpn.*", r".*nordvpn.*",
                r".*surfshark.*", r".*private.internet.access.*", r".*windscribe.*",
                r".*vyprvpn.*", r".*purevpn.*", r".*ipvanish.*", r".*hidemyass.*"
            ],
            "residential": [
                r".*broadband.*", r".*cable.*", r".*dsl.*", r".*fiber.*",
                r".*telecom.*", r".*communications.*", r".*att.*", r".*verizon.*",
                r".*comcast.*", r".*spectrum.*", r".*bt.*", r".*vodafone.*",
                r".*deutsche.telekom.*", r".*orange.*", r".*telefónica.*"
            ],
            "mobile": [
                r".*mobile.*", r".*wireless.*", r".*cellular.*", r".*3g.*",
                r".*4g.*", r".*5g.*", r".*lte.*", r".*t-mobile.*", r".*sprint.*",
                r".*verizon.wireless.*", r".*at&t.mobile.*"
            ]
        }
        
        self.risk_weights = {
            "suspicious_isp": 0.25,
            "non_browser_ua": 0.20,
            "missing_headers": 0.15,
            "headless_browser": 0.20,
            "high_frequency": 0.20
        }
        
        self.decision_threshold = 0.7
        
        if self.llm_enabled:
            print("🧠 LLM Reasoning Engine: ENABLED")
        else:
            print("⚡ LLM Reasoning Engine: DISABLED (Using pure logic)")
    
    def initialize_knowledge_base(self):
        os.makedirs("memory", exist_ok=True)
        
        if not os.path.exists(self.knowledge_file):
            base_knowledge = {
                "ip_records": {},
                "behavioral_stats": {
                    "total_requests": 0,
                    "blocked_requests": 0,
                    "false_positives": 0,
                    "false_negatives": 0,
                    "confidence_history": []
                },
                "learning_parameters": {
                    "decision_threshold": 0.7,
                    "adaptation_rate": 0.01
                },
                "last_updated": datetime.now().isoformat()
            }
            self.save_knowledge(base_knowledge)
        
        if not os.path.exists(self.logs_file):
            with open(self.logs_file, 'w') as f:
                json.dump([], f)
    
    def load_knowledge(self):
        try:
            with open(self.knowledge_file, 'r') as f:
                return json.load(f)
        except:
            return {"ip_records": {}, "behavioral_stats": {}}
    
    def save_knowledge(self, knowledge):
        with open(self.knowledge_file, 'w') as f:
            json.dump(knowledge, f, indent=2)
    
    def log_decision(self, fingerprint, analysis_result):
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "ip": fingerprint["ip_address"],
            "user_agent": fingerprint["user_agent"],
            "decision": analysis_result["decision"],
            "risk_score": analysis_result["risk_score"],
            "confidence": analysis_result["confidence"],
            "isp_type": analysis_result["isp_type"],
            "reasoning": analysis_result["reasoning"]
        }
        
        try:
            with open(self.logs_file, 'r') as f:
                logs = json.load(f)
            logs.append(log_entry)
            if len(logs) > 1000:
                logs = logs[-1000:]
            with open(self.logs_file, 'w') as f:
                json.dump(logs, f, indent=2)
        except Exception as e:
            print(f"Logging failed: {e}")
    
    def analyze_request(self, fingerprint: Dict) -> Dict:
        reasoning = []
        risk_factors = []
        
        isp_analysis = self.analyze_isp_semantics(fingerprint.get("isp", "unknown"))
        reasoning.append(isp_analysis["reasoning"])
        if isp_analysis["risk"] > 0:
            risk_factors.append(("suspicious_isp", isp_analysis["risk"]))
        
        ua_analysis = self.analyze_user_agent(fingerprint.get("user_agent", ""))
        reasoning.extend(ua_analysis["reasoning"])
        for risk_type, risk_value in ua_analysis["risks"]:
            risk_factors.append((risk_type, risk_value))
        
        header_analysis = self.analyze_headers(fingerprint.get("headers", {}))
        reasoning.extend(header_analysis["reasoning"])
        for risk_type, risk_value in header_analysis["risks"]:
            risk_factors.append((risk_type, risk_value))
        
        behavioral_analysis = self.analyze_behavior(fingerprint["ip_address"])
        reasoning.extend(behavioral_analysis["reasoning"])
        for risk_type, risk_value in behavioral_analysis["risks"]:
            risk_factors.append((risk_type, risk_value))
        
        risk_score = self.calculate_risk_score(risk_factors)
        decision, confidence = self.make_decision(risk_score, risk_factors)
        
        result = {
            "decision": decision,
            "risk_score": risk_score,
            "confidence": confidence,
            "reasoning": reasoning,
            "isp_type": isp_analysis["type"],
            "infrastructure": isp_analysis["infrastructure"],
            "risk_factors": risk_factors,
            "llm_enhanced": False
        }
        
        if self.llm_enabled:
            result = self.hybrid_agent.enhance_detection_result(result, fingerprint)
        
        self.log_decision(fingerprint, result)
        
        return result
    
    def analyze_isp_semantics(self, isp_name: str) -> Dict:
        isp_lower = isp_name.lower()
        
        for category, patterns in self.isp_patterns.items():
            for pattern in patterns:
                if re.match(pattern, isp_lower, re.IGNORECASE):
                    risk_mapping = {
                        "datacenter": 0.8,
                        "vpn_proxy": 0.7,
                        "residential": 0.1,
                        "mobile": 0.1
                    }
                    
                    infrastructure_mapping = {
                        "datacenter": "commercial_hosting",
                        "vpn_proxy": "privacy_network", 
                        "residential": "home_internet",
                        "mobile": "cellular_network"
                    }
                    
                    return {
                        "type": category,
                        "infrastructure": infrastructure_mapping[category],
                        "risk": risk_mapping[category],
                        "reasoning": f"ISP '{isp_name}' semantically matches {category} pattern '{pattern}'"
                    }
        
        return {
            "type": "unknown",
            "infrastructure": "unknown",
            "risk": 0.5,
            "reasoning": f"ISP '{isp_name}' doesn't match known patterns, defaulting to cautious assessment"
        }
    
    def analyze_user_agent(self, user_agent: str) -> Dict:
        reasoning = []
        risks = []
        ua_lower = user_agent.lower()
        
        non_browser_patterns = [
            "python", "requests", "curl", "wget", "go-http-client",
            "java", "scrapy", "node.js", "okhttp", "faraday"
        ]
        
        for pattern in non_browser_patterns:
            if pattern in ua_lower:
                reasoning.append(f"User-agent contains non-browser pattern: '{pattern}'")
                risks.append(("non_browser_ua", 0.9))
                break
        
        headless_patterns = [
            "headless", "phantomjs", "puppeteer", "selenium",
            "playwright", "chrome-lighthouse"
        ]
        
        for pattern in headless_patterns:
            if pattern in ua_lower:
                reasoning.append(f"User-agent indicates headless browser: '{pattern}'")
                risks.append(("headless_browser", 0.8))
                break
        
        if not any(browser in ua_lower for browser in ["mozilla", "chrome", "safari", "firefox"]):
            reasoning.append("User-agent missing standard browser signature")
            risks.append(("non_browser_ua", 0.7))
        
        if "mozilla" in ua_lower and "firefox" not in ua_lower and "chrome" not in ua_lower:
            reasoning.append("Suspicious Mozilla user-agent without browser specification")
            risks.append(("non_browser_ua", 0.6))
        
        if not reasoning:
            reasoning.append("User-agent appears to be legitimate browser")
            risks.append(("legitimate_browser", -0.3))
        
        return {"reasoning": reasoning, "risks": risks}
    
    def analyze_headers(self, headers: Dict) -> Dict:
        reasoning = []
        risks = []
        
        common_headers = ["accept", "accept-language", "accept-encoding"]
        missing_headers = [h for h in common_headers if h not in headers]
        
        if missing_headers:
            reasoning.append(f"Missing common headers: {', '.join(missing_headers)}")
            risks.append(("missing_headers", 0.3 + 0.1 * len(missing_headers)))
        
        if headers.get("dnt") == "1" and "mozilla" not in headers.get("user-agent", "").lower():
            reasoning.append("Do Not Track header without legitimate browser signature")
            risks.append(("suspicious_headers", 0.4))
        
        if "selenium" in str(headers).lower() or "puppeteer" in str(headers).lower():
            reasoning.append("Headers indicate automation framework")
            risks.append(("automation_framework", 0.9))
        
        if not reasoning:
            reasoning.append("Headers appear normal and complete")
            risks.append(("normal_headers", -0.2))
        
        return {"reasoning": reasoning, "risks": risks}
    
    def analyze_behavior(self, ip_address: str) -> Dict:
        reasoning = []
        risks = []
        knowledge = self.load_knowledge()
        
        ip_records = knowledge.get("ip_records", {})
        
        if ip_address in ip_records:
            record = ip_records[ip_address]
            request_count = record.get("request_count", 1)
            last_seen = datetime.fromisoformat(record.get("last_seen", datetime.now().isoformat()))
            time_since_last = datetime.now() - last_seen
            
            if time_since_last.total_seconds() < 1.0:
                reasoning.append(f"High request frequency detected: {time_since_last.total_seconds():.2f}s between requests")
                risks.append(("high_frequency", 0.6))
            
            if request_count > 10 and time_since_last.total_seconds() < 60:
                reasoning.append(f"Burst behavior: {request_count} requests in short timeframe")
                risks.append(("high_frequency", 0.8))
        else:
            reasoning.append("First time seeing this IP address")
            risks.append(("first_time_seen", 0.1))
        
        return {"reasoning": reasoning, "risks": risks}
    
    def calculate_risk_score(self, risk_factors: List[Tuple]) -> float:
        if not risk_factors:
            return 0.0
        
        total_risk = 0.0
        total_weight = 0.0
        
        for risk_type, risk_value in risk_factors:
            weight = self.risk_weights.get(risk_type, 0.1)
            total_risk += risk_value * weight
            total_weight += weight
        
        normalized_risk = total_risk / total_weight if total_weight > 0 else 0.0
        return min(max(normalized_risk, 0.0), 1.0)
    
    def make_decision(self, risk_score: float, risk_factors: List[Tuple]) -> Tuple[str, float]:
        knowledge = self.load_knowledge()
        current_threshold = knowledge.get("learning_parameters", {}).get("decision_threshold", self.decision_threshold)
        
        confidence_factors = []
        for risk_type, risk_value in risk_factors:
            if risk_value > 0.7:
                confidence_factors.append(0.9)
            elif risk_value > 0.5:
                confidence_factors.append(0.7)
            elif risk_value > 0.3:
                confidence_factors.append(0.5)
            else:
                confidence_factors.append(0.3)
        
        confidence = np.mean(confidence_factors) if confidence_factors else 0.5
        
        if risk_score >= current_threshold:
            return "BLOCK", confidence
        else:
            return "ALLOW", confidence
    
    def update_knowledge_base(self, fingerprint: Dict, analysis_result: Dict):
        knowledge = self.load_knowledge()
        ip_address = fingerprint["ip_address"]
        
        if ip_address not in knowledge.get("ip_records", {}):
            knowledge.setdefault("ip_records", {})[ip_address] = {
                "first_seen": datetime.now().isoformat(),
                "request_count": 0,
                "decision_history": [],
                "isp": fingerprint.get("isp", "unknown")
            }
        
        record = knowledge["ip_records"][ip_address]
        record["last_seen"] = datetime.now().isoformat()
        record["request_count"] = record.get("request_count", 0) + 1
        record["last_decision"] = analysis_result["decision"]
        record["last_risk_score"] = analysis_result["risk_score"]
        record["confidence"] = analysis_result["confidence"]
        record["isp_type"] = analysis_result["isp_type"]
        
        decision_entry = {
            "timestamp": datetime.now().isoformat(),
            "decision": analysis_result["decision"],
            "risk_score": analysis_result["risk_score"],
            "confidence": analysis_result["confidence"]
        }
        record.setdefault("decision_history", []).append(decision_entry)
        
        if len(record["decision_history"]) > 10:
            record["decision_history"] = record["decision_history"][-10:]
        
        stats = knowledge.setdefault("behavioral_stats", {})
        stats["total_requests"] = stats.get("total_requests", 0) + 1
        if analysis_result["decision"] == "BLOCK":
            stats["blocked_requests"] = stats.get("blocked_requests", 0) + 1
        
        self.adaptive_learning(knowledge, analysis_result)
        
        knowledge["last_updated"] = datetime.now().isoformat()
        self.save_knowledge(knowledge)
    
    def adaptive_learning(self, knowledge: Dict, analysis_result: Dict):
        learning_params = knowledge.setdefault("learning_parameters", {})
        current_threshold = learning_params.get("decision_threshold", self.decision_threshold)
        adaptation_rate = learning_params.get("adaptation_rate", 0.01)
        
        stats = knowledge.get("behavioral_stats", {})
        total_requests = stats.get("total_requests", 1)
        blocked_requests = stats.get("blocked_requests", 0)
        
        block_ratio = blocked_requests / total_requests
        
        if block_ratio > 0.2:
            new_threshold = current_threshold + adaptation_rate
        elif block_ratio < 0.1:
            new_threshold = current_threshold - adaptation_rate
        else:
            new_threshold = current_threshold
        
        learning_params["decision_threshold"] = max(0.3, min(0.9, new_threshold))
        
        confidence_history = knowledge.setdefault("behavioral_stats", {}).setdefault("confidence_history", [])
        confidence_history.append({
            "timestamp": datetime.now().isoformat(),
            "confidence": analysis_result["confidence"],
            "threshold": learning_params["decision_threshold"]
        })
        
        if len(confidence_history) > 100:
            confidence_history = confidence_history[-50:]
    
    def periodic_llm_analysis(self):
        if not self.llm_enabled:
            return
        
        try:
            knowledge = self.load_knowledge()
            system_metrics = {
                "recent_activity": knowledge.get("behavioral_stats", {}).get("confidence_history", [])[-20:],
                "block_ratio": knowledge.get("behavioral_stats", {}).get("blocked_requests", 0) / 
                              max(1, knowledge.get("behavioral_stats", {}).get("total_requests", 1)),
                "average_confidence": np.mean([h.get("confidence", 0) for h in 
                    knowledge.get("behavioral_stats", {}).get("confidence_history", [])[-10:]]) if 
                    knowledge.get("behavioral_stats", {}).get("confidence_history") else 0.5
            }
            
            analysis_result = self.hybrid_agent.perform_periodic_analysis(system_metrics)
            
            if analysis_result.get("weight_adjustments"):
                self._apply_llm_weight_adjustments(analysis_result["weight_adjustments"])
            
            self._log_llm_analysis(analysis_result)
            
        except Exception as e:
            print(f"Periodic LLM analysis failed: {e}")
    
    def _apply_llm_weight_adjustments(self, adjustments: Dict):
        for factor, new_weight in adjustments.items():
            if factor in self.risk_weights:
                current = self.risk_weights[factor]
                adjustment = (new_weight - current) * 0.2
                self.risk_weights[factor] = max(0.05, min(0.5, current + adjustment))
    
    def _log_llm_analysis(self, analysis_result: Dict):
        log_entry = {
            "timestamp": datetime.now().isoformat(),
            "type": "llm_analysis",
            "result": analysis_result
        }
        
        try:
            with open(self.logs_file, 'r') as f:
                logs = json.load(f)
            logs.append(log_entry)
            with open(self.logs_file, 'w') as f:
                json.dump(logs, f, indent=2)
        except Exception as e:
            print(f"Failed to log LLM analysis: {e}")