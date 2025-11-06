"""
System Metrics and Analytics Endpoint
Provides insights into system performance and learning
"""
from fastapi import APIRouter
import json
import os
from datetime import datetime, timedelta

router = APIRouter()

@router.get("/metrics")
async def get_system_metrics():
    memory_file = "memory/knowledge.json"
    logs_file = "memory/logs.json"
    
    metrics = {
        "system_status": "operational",
        "timestamp": datetime.now().isoformat(),
        "decisions_made": 0,
        "block_ratio": 0.0,
        "average_confidence": 0.0,
        "recent_activity": [],
        "isp_distribution": {},
        "risk_distribution": {}
    }
    
    try:
        if os.path.exists(memory_file):
            with open(memory_file, 'r') as f:
                knowledge = json.load(f)
            
            metrics["decisions_made"] = len(knowledge.get("ip_records", {}))
            
            blocks = sum(1 for record in knowledge.get("ip_records", {}).values() 
                        if record.get("last_decision") == "BLOCK")
            metrics["block_ratio"] = blocks / metrics["decisions_made"] if metrics["decisions_made"] > 0 else 0.0
            
            confidences = [record.get("confidence", 0) for record in knowledge.get("ip_records", {}).values()]
            metrics["average_confidence"] = sum(confidences) / len(confidences) if confidences else 0.0
            
            isp_types = [record.get("isp_type", "unknown") for record in knowledge.get("ip_records", {}).values()]
            metrics["isp_distribution"] = {isp: isp_types.count(isp) for isp in set(isp_types)}
        
        if os.path.exists(logs_file):
            with open(logs_file, 'r') as f:
                logs = json.load(f)
            
            metrics["recent_activity"] = logs[-10:] if logs else []
            
    except Exception as e:
        metrics["error"] = f"Metrics calculation failed: {str(e)}"
    
    return metrics

@router.get("/dashboard")
async def get_dashboard():
    metrics = await get_system_metrics()
    
    dashboard = {
        "system_overview": {
            "status": "🟢 OPERATIONAL",
            "uptime": "unknown",
            "version": "2.1.0",
            "ai_mode": "AUTONOMOUS_REASONING"
        },
        "security_metrics": {
            "total_decisions": metrics["decisions_made"],
            "block_rate": f"{metrics['block_ratio'] * 100:.1f}%",
            "average_confidence": f"{metrics['average_confidence'] * 100:.1f}%",
            "threat_level": "LOW" if metrics['block_ratio'] < 0.1 else "MEDIUM" if metrics['block_ratio'] < 0.3 else "HIGH"
        },
        "traffic_analysis": metrics["isp_distribution"],
        "recent_decisions": metrics["recent_activity"]
    }
    
    return dashboard