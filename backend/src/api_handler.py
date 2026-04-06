"""
REST API Handler for LogSentinel-Pro backend.
Provides HTTP endpoints for security operations and data retrieval.
"""

import json
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict
from enum import Enum
import logging


class ResponseStatus(Enum):
    """API response statuses"""
    SUCCESS = 200
    CREATED = 201
    BAD_REQUEST = 400
    UNAUTHORIZED = 401
    FORBIDDEN = 403
    NOT_FOUND = 404
    INTERNAL_ERROR = 500


@dataclass
class APIRequest:
    """API request record"""
    request_id: str
    endpoint: str
    method: str
    timestamp: str
    user_agent: str
    ip_address: str
    status_code: int
    response_time_ms: float


@dataclass
class APIResponse:
    """API response envelope"""
    status: int
    message: str
    data: Optional[Dict[str, Any]] = None
    errors: Optional[List[str]] = None
    timestamp: str = None
    
    def __post_init__(self):
        if self.timestamp is None:
            self.timestamp = datetime.utcnow().isoformat()


class APIHandler:
    """REST API request handler"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.request_history = []
        self.api_keys = self._initialize_api_keys()
        self.rate_limits = {}
        
    def _initialize_api_keys(self) -> Dict[str, Dict[str, Any]]:
        """Initialize API keys and permissions"""
        return {
            "demo_key_123": {
                "active": True,
                "permissions": ["read", "write"],
                "created": "2026-01-01",
                "rate_limit": 1000
            }
        }
    
    def validate_request(self, request_data: Dict[str, Any]) -> tuple:
        """Validate incoming API request
        
        Args:
            request_data: Request data
            
        Returns:
            Tuple of (is_valid, error_message)
        """
        required_fields = ["method", "endpoint", "api_key"]
        
        for field in required_fields:
            if field not in request_data:
                return False, f"Missing required field: {field}"
        
        api_key = request_data.get("api_key")
        if api_key not in self.api_keys:
            return False, "Invalid API key"
        
        if not self.api_keys[api_key]["active"]:
            return False, "API key is inactive"
        
        return True, None
    
    def handle_threat_analysis_request(self, data: Dict[str, Any]) -> APIResponse:
        """Handle threat analysis API request
        
        Args:
            data: Request data with log content
            
        Returns:
            API response
        """
        if "log_content" not in data:
            return APIResponse(
                status=ResponseStatus.BAD_REQUEST.value,
                message="Missing log_content field",
                errors=["log_content is required"]
            )
        
        # Simulate threat analysis
        results = {
            "analysis_id": self._generate_id(),
            "threats_detected": 2,
            "threat_level": "HIGH",
            "detections": [
                {"type": "SQL_INJECTION", "confidence": 0.95},
                {"type": "UNAUTHORIZED_ACCESS", "confidence": 0.87}
            ]
        }
        
        return APIResponse(
            status=ResponseStatus.SUCCESS.value,
            message="Analysis completed successfully",
            data=results
        )
    
    def handle_cve_check_request(self, data: Dict[str, Any]) -> APIResponse:
        """Handle CVE check API request
        
        Args:
            data: Request data with software info
            
        Returns:
            API response
        """
        if "software" not in data or "version" not in data:
            return APIResponse(
                status=ResponseStatus.BAD_REQUEST.value,
                message="Missing software or version",
                errors=["software and version are required"]
            )
        
        software = data["software"]
        version = data["version"]
        
        results = {
            "software": software,
            "version": version,
            "vulnerable": True,
            "cves": [
                {"id": "CVE-2023-0001", "severity": "CRITICAL", "cvss": 9.8},
                {"id": "CVE-2023-0002", "severity": "HIGH", "cvss": 8.6}
            ]
        }
        
        return APIResponse(
            status=ResponseStatus.SUCCESS.value,
            message="CVE check completed",
            data=results
        )
    
    def handle_alert_creation_request(self, data: Dict[str, Any]) -> APIResponse:
        """Handle alert creation API request
        
        Args:
            data: Alert creation data
            
        Returns:
            API response
        """
        required_fields = ["title", "message", "severity"]
        missing = [f for f in required_fields if f not in data]
        
        if missing:
            return APIResponse(
                status=ResponseStatus.BAD_REQUEST.value,
                message="Missing required fields",
                errors=[f"Missing: {', '.join(missing)}"]
            )
        
        alert = {
            "alert_id": self._generate_id(),
            "title": data["title"],
            "message": data["message"],
            "severity": data["severity"],
            "status": "created",
            "timestamp": datetime.utcnow().isoformat()
        }
        
        return APIResponse(
            status=ResponseStatus.CREATED.value,
            message="Alert created successfully",
            data=alert
        )
    
    def handle_dashboard_data_request(self, data: Dict[str, Any]) -> APIResponse:
        """Handle dashboard data request
        
        Args:
            data: Request parameters
            
        Returns:
            API response with dashboard data
        """
        dashboard_data = {
            "summary": {
                "total_threats": 1543,
                "critical_alerts": 12,
                "high_alerts": 47,
                "vulnerabilities": 89
            },
            "recent_threats": [
                {"threat": "SQL_INJECTION", "count": 34, "last_seen": "2026-04-07T10:30:00Z"},
                {"threat": "XSS_ATTACK", "count": 28, "last_seen": "2026-04-07T09:15:00Z"},
                {"threat": "DDOS_ATTACK", "count": 15, "last_seen": "2026-04-07T08:45:00Z"}
            ],
            "compliance_status": {
                "sox": "91%",
                "pci_dss": "95%",
                "hipaa": "88%"
            },
            "system_health": {
                "uptime": "99.9%",
                "response_time_ms": 145,
                "requests_per_minute": 2341
            }
        }
        
        return APIResponse(
            status=ResponseStatus.SUCCESS.value,
            message="Dashboard data retrieved",
            data=dashboard_data
        )
    
    def handle_audit_log_request(self, data: Dict[str, Any]) -> APIResponse:
        """Handle audit log request
        
        Args:
            data: Audit log query parameters
            
        Returns:
            API response with audit logs
        """
        limit = data.get("limit", 50)
        offset = data.get("offset", 0)
        
        logs = [
            {
                "id": i,
                "action": "threat_detected",
                "user": "system",
                "timestamp": f"2026-04-07T{10+i%3:02d}:{i%60:02d}:00Z",
                "details": f"Threat {i} detected"
            }
            for i in range(offset, min(offset + limit, 100))
        ]
        
        return APIResponse(
            status=ResponseStatus.SUCCESS.value,
            message="Audit logs retrieved",
            data={
                "total": 1000,
                "limit": limit,
                "offset": offset,
                "logs": logs
            }
        )
    
    def log_request(self, endpoint: str, method: str, ip_address: str, status_code: int, response_time_ms: float) -> None:
        """Log API request
        
        Args:
            endpoint: API endpoint
            method: HTTP method
            ip_address: Client IP
            status_code: Response status code
            response_time_ms: Response time in milliseconds
        """
        request = APIRequest(
            request_id=self._generate_id(),
            endpoint=endpoint,
            method=method,
            timestamp=datetime.utcnow().isoformat(),
            user_agent="LogSentinel-Client/3.0",
            ip_address=ip_address,
            status_code=status_code,
            response_time_ms=response_time_ms
        )
        
        self.request_history.append(request)
    
    def _generate_id(self) -> str:
        """Generate unique ID"""
        import hashlib
        timestamp = datetime.utcnow().isoformat()
        return hashlib.md5(timestamp.encode()).hexdigest()[:12]
    
    def get_api_statistics(self) -> Dict[str, Any]:
        """Get API statistics
        
        Returns:
            API usage statistics
        """
        if not self.request_history:
            return {"total_requests": 0}
        
        status_counts = {}
        for req in self.request_history:
            status = req.status_code
            status_counts[status] = status_counts.get(status, 0) + 1
        
        response_times = [r.response_time_ms for r in self.request_history]
        
        return {
            "total_requests": len(self.request_history),
            "status_distribution": status_counts,
            "avg_response_time_ms": sum(response_times) / len(response_times),
            "max_response_time_ms": max(response_times),
            "min_response_time_ms": min(response_times),
            "timestamp": datetime.utcnow().isoformat()
        }
    
    def get_request_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get request history
        
        Args:
            limit: Number of requests to return
            
        Returns:
            List of API requests
        """
        return [
            {
                "id": r.request_id,
                "endpoint": r.endpoint,
                "method": r.method,
                "status": r.status_code,
                "response_time_ms": r.response_time_ms,
                "timestamp": r.timestamp
            }
            for r in self.request_history[-limit:]
        ]
