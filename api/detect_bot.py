"""
Bot Detection API Endpoint
Core detection logic with semantic reasoning and LLM integration
"""
from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel
from datetime import datetime
import json
import os

from utils.agent_core import DefenseAgent
from utils.fingerprint import RequestFingerprinter

router = APIRouter()

class DetectionRequest(BaseModel):
    ip_address: str
    user_agent: str
    headers: dict = {}
    request_path: str = "/"
    http_method: str = "GET"

class DetectionResponse(BaseModel):
    decision: str
    risk_score: float
    confidence: float
    reasoning: list
    isp_type: str
    infrastructure: str
    timestamp: str
    llm_enhanced: bool = False
    enhanced_reasoning: str = ""
    isp_verification: dict = None

@router.post("/detect_bot", response_model=DetectionResponse)
async def detect_bot(request: DetectionRequest):
    try:
        llm_endpoint = os.getenv("LLM_ENDPOINT")
        agent = DefenseAgent(llm_endpoint)
        
        fingerprinter = RequestFingerprinter()
        fingerprint = fingerprinter.create_fingerprint(
            ip_address=request.ip_address,
            user_agent=request.user_agent,
            headers=request.headers,
            path=request.request_path,
            method=request.http_method
        )
        
        analysis_result = agent.analyze_request(fingerprint)
        agent.update_knowledge_base(fingerprint, analysis_result)
        
        return DetectionResponse(
            decision=analysis_result["decision"],
            risk_score=analysis_result["risk_score"],
            confidence=analysis_result["confidence"],
            reasoning=analysis_result["reasoning"],
            isp_type=analysis_result["isp_type"],
            infrastructure=analysis_result["infrastructure"],
            timestamp=datetime.now().isoformat(),
            llm_enhanced=analysis_result.get("llm_enhanced", False),
            enhanced_reasoning=analysis_result.get("enhanced_reasoning", ""),
            isp_verification=analysis_result.get("isp_verification")
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Analysis failed: {str(e)}")

@router.post("/bulk_detect")
async def bulk_detect(requests: list[DetectionRequest]):
    results = []
    llm_endpoint = os.getenv("LLM_ENDPOINT")
    agent = DefenseAgent(llm_endpoint)
    
    for req in requests:
        fingerprinter = RequestFingerprinter()
        fingerprint = fingerprinter.create_fingerprint(
            ip_address=req.ip_address,
            user_agent=req.user_agent,
            headers=req.headers
        )
        
        analysis_result = agent.analyze_request(fingerprint)
        agent.update_knowledge_base(fingerprint, analysis_result)
        
        results.append({
            "ip": req.ip_address,
            "user_agent": req.user_agent,
            **analysis_result
        })
    
    return {"results": results, "total_processed": len(results)}