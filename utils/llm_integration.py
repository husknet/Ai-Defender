"""
LLM Integration Layer for Advanced Reasoning
Optional self-hosted LLM for natural language reasoning verification
"""
import json
import os
from typing import Dict, List, Optional
import requests

class LLMReasoningEngine:
    def __init__(self, llm_endpoint: Optional[str] = None):
        self.llm_endpoint = llm_endpoint
        self.is_active = bool(llm_endpoint)
        self.fallback_mode = not self.is_active
        
        self.reasoning_templates = {
            "isp_verification": """
            Analyze this ISP name and determine if it behaves like a datacenter, VPN, residential, or mobile provider.
            Consider: infrastructure type, typical usage patterns, business model.
            
            ISP: {isp_name}
            Current Assessment: {current_assessment}
            Confidence: {confidence}
            
            Provide verification reasoning and suggest improvements to the assessment.
            """,
            
            "decision_rationale": """
            Review this security decision and provide improved natural language reasoning.
            
            IP: {ip_address}
            User Agent: {user_agent}
            ISP: {isp_name} ({isp_type})
            Risk Factors: {risk_factors}
            Current Decision: {decision}
            Risk Score: {risk_score}
            
            Generate clear, concise reasoning that explains the decision to a security analyst.
            Focus on the most relevant factors and their implications.
            """,
            
            "pattern_analysis": """
            Analyze these behavioral patterns and suggest weight adjustments for risk factors.
            
            Recent Decisions: {recent_decisions}
            Block Ratio: {block_ratio}
            Confidence Trend: {confidence_trend}
            
            Suggest which risk factors should have increased/decreased weights based on patterns.
            """
        }
    
    def verify_isp_assessment(self, isp_name: str, current_assessment: str, confidence: float) -> Dict:
        if self.fallback_mode:
            return self._fallback_isp_verification(isp_name, current_assessment, confidence)
        
        prompt = self.reasoning_templates["isp_verification"].format(
            isp_name=isp_name,
            current_assessment=current_assessment,
            confidence=confidence
        )
        
        try:
            response = self._query_llm(prompt)
            return {
                "verified_assessment": response.get("assessment", current_assessment),
                "reasoning": response.get("reasoning", "LLM verification unavailable"),
                "confidence_boost": response.get("confidence_boost", 0.0),
                "suggested_improvements": response.get("suggested_improvements", [])
            }
        except Exception as e:
            return self._fallback_isp_verification(isp_name, current_assessment, confidence)
    
    def enhance_decision_rationale(self, detection_data: Dict) -> str:
        if self.fallback_mode:
            return self._fallback_decision_rationale(detection_data)
        
        prompt = self.reasoning_templates["decision_rationale"].format(
            ip_address=detection_data.get("ip_address", "unknown"),
            user_agent=detection_data.get("user_agent", "unknown"),
            isp_name=detection_data.get("isp", "unknown"),
            isp_type=detection_data.get("isp_type", "unknown"),
            risk_factors=json.dumps(detection_data.get("risk_factors", [])),
            decision=detection_data.get("decision", "UNKNOWN"),
            risk_score=detection_data.get("risk_score", 0.0)
        )
        
        try:
            response = self._query_llm(prompt)
            return response.get("enhanced_reasoning", self._fallback_decision_rationale(detection_data))
        except Exception as e:
            return self._fallback_decision_rationale(detection_data)
    
    def analyze_learning_patterns(self, system_metrics: Dict) -> Dict:
        if self.fallback_mode:
            return self._fallback_pattern_analysis(system_metrics)
        
        prompt = self.reasoning_templates["pattern_analysis"].format(
            recent_decisions=json.dumps(system_metrics.get("recent_activity", [])[-5:]),
            block_ratio=system_metrics.get("block_ratio", 0.0),
            confidence_trend=system_metrics.get("average_confidence", 0.0)
        )
        
        try:
            response = self._query_llm(prompt)
            return {
                "weight_adjustments": response.get("suggested_weights", {}),
                "pattern_insights": response.get("insights", []),
                "threshold_recommendation": response.get("threshold_suggestion", None)
            }
        except Exception as e:
            return self._fallback_pattern_analysis(system_metrics)
    
    def _query_llm(self, prompt: str) -> Dict:
        if not self.llm_endpoint:
            raise ValueError("LLM endpoint not configured")
        
        payload = {
            "model": "llama2",
            "prompt": prompt,
            "stream": False,
            "options": {
                "temperature": 0.3,
                "top_p": 0.9,
                "max_tokens": 500
            }
        }
        
        response = requests.post(
            f"{self.llm_endpoint}/api/generate",
            json=payload,
            timeout=30
        )
        response.raise_for_status()
        
        result = response.json()
        return self._parse_llm_response(result.get("response", ""))
    
    def _parse_llm_response(self, llm_output: str) -> Dict:
        try:
            if "{" in llm_output and "}" in llm_output:
                start = llm_output.index("{")
                end = llm_output.rindex("}") + 1
                json_str = llm_output[start:end]
                return json.loads(json_str)
            
            lines = llm_output.split("\n")
            parsed = {}
            current_key = None
            current_value = []
            
            for line in lines:
                line = line.strip()
                if ":" in line and not line.startswith(" "):
                    if current_key and current_value:
                        parsed[current_key] = "\n".join(current_value).strip()
                    
                    key, value = line.split(":", 1)
                    current_key = key.strip().lower()
                    current_value = [value.strip()]
                elif current_key and line:
                    current_value.append(line)
            
            if current_key and current_value:
                parsed[current_key] = "\n".join(current_value).strip()
            
            return parsed
            
        except Exception as e:
            return {"error": f"Failed to parse LLM response: {str(e)}", "raw_output": llm_output}
    
    def _fallback_isp_verification(self, isp_name: str, current_assessment: str, confidence: float) -> Dict:
        return {
            "verified_assessment": current_assessment,
            "reasoning": f"Fallback verification: ISP '{isp_name}' assessed as {current_assessment}",
            "confidence_boost": 0.0,
            "suggested_improvements": ["LLM verification unavailable - using semantic patterns only"]
        }
    
    def _fallback_decision_rationale(self, detection_data: Dict) -> str:
        risk_factors = detection_data.get("risk_factors", [])
        primary_risks = [f"{risk_type} (score: {risk_value})" for risk_type, risk_value in risk_factors[:3]]
        
        return f"Automated analysis detected: {', '.join(primary_risks)}. " \
               f"ISP type: {detection_data.get('isp_type', 'unknown')}. " \
               f"Overall risk score: {detection_data.get('risk_score', 0.0):.2f}"
    
    def _fallback_pattern_analysis(self, system_metrics: Dict) -> Dict:
        return {
            "weight_adjustments": {},
            "pattern_insights": ["LLM analysis unavailable for pattern insights"],
            "threshold_recommendation": None
        }


class HybridReasoningAgent:
    def __init__(self, llm_endpoint: Optional[str] = None):
        self.llm_engine = LLMReasoningEngine(llm_endpoint)
        self.enhancement_enabled = self.llm_engine.is_active
    
    def enhance_detection_result(self, detection_result: Dict, fingerprint: Dict) -> Dict:
        if not self.enhancement_enabled:
            return detection_result
        
        try:
            enhanced_reasoning = self.llm_engine.enhance_decision_rationale({
                **fingerprint,
                **detection_result
            })
            
            detection_result["enhanced_reasoning"] = enhanced_reasoning
            detection_result["llm_enhanced"] = True
            
            isp_verification = self.llm_engine.verify_isp_assessment(
                isp_name=fingerprint.get("isp", "unknown"),
                current_assessment=detection_result.get("isp_type", "unknown"),
                confidence=detection_result.get("confidence", 0.5)
            )
            
            detection_result["isp_verification"] = isp_verification
            
        except Exception as e:
            detection_result["llm_enhanced"] = False
            detection_result["llm_error"] = str(e)
        
        return detection_result
    
    def perform_periodic_analysis(self, system_metrics: Dict) -> Dict:
        if not self.enhancement_enabled:
            return {"llm_analysis": "disabled"}
        
        try:
            analysis_result = self.llm_engine.analyze_learning_patterns(system_metrics)
            return analysis_result
        except Exception as e:
            return {"llm_analysis": "failed", "error": str(e)}