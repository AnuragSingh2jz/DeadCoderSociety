"""
Advanced threat detection engine with real-time pattern matching and signature detection.
Provides pattern-based threat detection with threat scoring and alert capabilities.
"""

import json
import hashlib
import re
from datetime import datetime
from typing import Dict, List, Tuple, Any
from dataclasses import dataclass, asdict
from enum import Enum
import logging


class ThreatLevel(Enum):
    """Threat severity levels"""
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


@dataclass
class ThreatSignature:
    """Threat signature definition"""
    pattern: str
    name: str
    threat_level: ThreatLevel
    description: str
    tags: List[str]
    regex_compiled: Any = None
    
    def __post_init__(self):
        self.regex_compiled = re.compile(self.pattern, re.IGNORECASE)


@dataclass
class DetectionResult:
    """Result of threat detection"""
    detected: bool
    threat_level: ThreatLevel
    signature_name: str
    pattern_matched: str
    timestamp: str
    log_line: str
    confidence_score: float
    tags: List[str]


class AdvancedThreatDetector:
    """Advanced threat detection engine"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.signatures = self._initialize_signatures()
        self.detection_history = []
        self.threat_patterns = self._build_threat_patterns()
        
    def _initialize_signatures(self) -> List[ThreatSignature]:
        """Initialize threat signatures database"""
        return [
            ThreatSignature(
                pattern=r"(?:union\s+select|select\s+.*\s+from|insert\s+into|delete\s+from|drop\s+table)",
                name="SQL_INJECTION",
                threat_level=ThreatLevel.CRITICAL,
                description="SQL injection attack detected",
                tags=["injection", "database", "sql"]
            ),
            ThreatSignature(
                pattern=r"(?:bash|cmd|powershell|sh)\s*-[a-z]",
                name="COMMAND_INJECTION",
                threat_level=ThreatLevel.CRITICAL,
                description="Command injection attack detected",
                tags=["injection", "shell", "command"]
            ),
            ThreatSignature(
                pattern=r"<script[^>]*>.*?</script>|javascript:|onerror=|onload=",
                name="XSS_ATTACK",
                threat_level=ThreatLevel.HIGH,
                description="Cross-site scripting (XSS) attack detected",
                tags=["web", "xss", "injection"]
            ),
            ThreatSignature(
                pattern=r"(?:root|admin)\s+login|unauthorized\s+access|authentication\s+failed",
                name="UNAUTHORIZED_ACCESS",
                threat_level=ThreatLevel.HIGH,
                description="Unauthorized access attempt detected",
                tags=["authentication", "access", "security"]
            ),
            ThreatSignature(
                pattern=r"(?:ddos|denial\s+of\s+service|flood|syn|udp\s+flood)",
                name="DDOS_ATTACK",
                threat_level=ThreatLevel.CRITICAL,
                description="DDoS attack detected",
                tags=["network", "attack", "ddos"]
            ),
            ThreatSignature(
                pattern=r"(?:malware|virus|trojan|ransomware|worm|botnet)",
                name="MALWARE_DETECTED",
                threat_level=ThreatLevel.CRITICAL,
                description="Malware detected",
                tags=["malware", "security", "threat"]
            ),
            ThreatSignature(
                pattern=r"(?:brute\s+force|password\s+attack|credential|brute)",
                name="BRUTE_FORCE_ATTACK",
                threat_level=ThreatLevel.HIGH,
                description="Brute force attack detected",
                tags=["authentication", "attack", "password"]
            ),
            ThreatSignature(
                pattern=r"(?:privilege\s+escalation|sudo|setuid|privilege\s+elevation)",
                name="PRIVILEGE_ESCALATION",
                threat_level=ThreatLevel.CRITICAL,
                description="Privilege escalation attempt detected",
                tags=["privilege", "security", "attack"]
            ),
        ]
    
    def _build_threat_patterns(self) -> Dict[str, float]:
        """Build threat pattern database with confidence scores"""
        return {
            "sql_keywords": 0.95,
            "command_keywords": 0.90,
            "xss_vectors": 0.85,
            "ddos_indicators": 0.92,
            "malware_signatures": 0.98,
        }
    
    def analyze_log(self, log_line: str) -> Tuple[List[DetectionResult], float]:
        """Analyze log line for threats
        
        Args:
            log_line: Log line to analyze
            
        Returns:
            Tuple of (detection_results, aggregate_threat_score)
        """
        results = []
        max_threat = ThreatLevel.INFO
        
        for signature in self.signatures:
            match = signature.regex_compiled.search(log_line)
            if match:
                confidence = self._calculate_confidence(log_line, signature)
                result = DetectionResult(
                    detected=True,
                    threat_level=signature.threat_level,
                    signature_name=signature.name,
                    pattern_matched=match.group(0),
                    timestamp=datetime.utcnow().isoformat(),
                    log_line=log_line,
                    confidence_score=confidence,
                    tags=signature.tags
                )
                results.append(result)
                
                if signature.threat_level.value > max_threat.value:
                    max_threat = signature.threat_level
                
                self.detection_history.append(result)
        
        aggregate_score = (max_threat.value / 5.0) if results else 0.0
        return results, aggregate_score
    
    def _calculate_confidence(self, log_line: str, signature: ThreatSignature) -> float:
        """Calculate confidence score for detection"""
        base_confidence = 0.8
        
        # Increase confidence for multiple indicators
        indicators_count = len(re.findall(signature.regex_compiled, log_line))
        context_boost = min(indicators_count * 0.1, 0.2)
        
        return min(base_confidence + context_boost, 1.0)
    
    def batch_analyze(self, log_lines: List[str]) -> Dict[str, Any]:
        """Analyze multiple log lines
        
        Args:
            log_lines: List of log lines
            
        Returns:
            Analysis results with statistics
        """
        all_results = []
        threat_counts = {level.name: 0 for level in ThreatLevel}
        signature_hits = {}
        
        for line in log_lines:
            detections, _ = self.analyze_log(line)
            all_results.extend(detections)
            
            for detection in detections:
                threat_counts[detection.threat_level.name] += 1
                sig_name = detection.signature_name
                signature_hits[sig_name] = signature_hits.get(sig_name, 0) + 1
        
        return {
            "total_detections": len(all_results),
            "threat_distribution": threat_counts,
            "signature_hits": signature_hits,
            "detection_results": [asdict(r) for r in all_results],
            "analysis_timestamp": datetime.utcnow().isoformat()
        }
    
    def get_threat_alert(self, results: List[DetectionResult]) -> Dict[str, Any]:
        """Generate threat alert from detection results
        
        Args:
            results: Detection results
            
        Returns:
            Alert payload
        """
        if not results:
            return None
        
        max_threat = max(r.threat_level for r in results)
        
        return {
            "alert_id": hashlib.md5(str(datetime.utcnow()).encode()).hexdigest(),
            "threat_level": max_threat.name,
            "threat_count": len(results),
            "detections": [asdict(r) for r in results],
            "timestamp": datetime.utcnow().isoformat(),
            "action_required": max_threat.value >= ThreatLevel.HIGH.value
        }
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get detection statistics"""
        if not self.detection_history:
            return {"total_detections": 0, "threats_by_level": {}}
        
        threats_by_level = {}
        for detection in self.detection_history:
            level = detection.threat_level.name
            threats_by_level[level] = threats_by_level.get(level, 0) + 1
        
        return {
            "total_detections": len(self.detection_history),
            "threats_by_level": threats_by_level,
            "signatures_triggered": len(set(d.signature_name for d in self.detection_history))
        }
