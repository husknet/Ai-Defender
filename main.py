"""
BAD Defender - Main Application Entry Point
Autonomous AI system for bot and anomaly detection
"""
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware
import uvicorn
import os
from datetime import datetime

from api.detect_bot import router as detect_router
from api.get_client_ip import router as ip_router
from api.metrics import router as metrics_router

app = FastAPI(
    title="BAD Defender",
    description="Bot & Anomaly Detection Defender - Autonomous AI Security System with LLM Reasoning",
    version="2.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

app.mount("/public", StaticFiles(directory="public"), name="public")

app.include_router(detect_router, prefix="/api")
app.include_router(ip_router, prefix="/api")
app.include_router(metrics_router, prefix="/api")

@app.get("/", response_class=HTMLResponse)
async def serve_frontend():
    with open("public/index.html", "r") as f:
        return HTMLResponse(content=f.read())

@app.on_event("startup")
async def startup_event():
    print(f"🚀 BAD Defender starting up at {datetime.now()}")
    print("🤖 Autonomous AI Core Initialized")
    print("🛡️  Semantic Reasoning Engine Active")
    print("📊 Self-Learning Memory System Ready")
    
    llm_endpoint = os.getenv("LLM_ENDPOINT")
    if llm_endpoint:
        print(f"🧠 LLM Integration: ENABLED ({llm_endpoint})")
    else:
        print("⚡ LLM Integration: DISABLED (Set LLM_ENDPOINT env var to enable)")

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=8080,
        reload=True,
        log_level="info"
    )