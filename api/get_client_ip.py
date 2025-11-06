"""
Client IP Detection Endpoint
Extracts and analyzes client IP information
"""
from fastapi import APIRouter, Request

router = APIRouter()

@router.get("/get_client_ip")
async def get_client_ip(request: Request):
    client_ip = request.client.host
    forwarded_for = request.headers.get("x-forwarded-for")
    real_ip = request.headers.get("x-real-ip")
    
    connection_info = {
        "client_ip": client_ip,
        "x_forwarded_for": forwarded_for,
        "x_real_ip": real_ip,
        "user_agent": request.headers.get("user-agent"),
        "headers_received": dict(request.headers)
    }
    
    return connection_info