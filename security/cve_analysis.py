"""
CVE vulnerability analysis system with CVSS scoring and exploit detection.
Provides comprehensive vulnerability scanning and remediation recommendations.
"""

import json
import http.client
from datetime import datetime
from typing import Dict, List, Any, Tuple
from dataclasses import dataclass
from enum import Enum
import logging


class CVESScore(Enum):
    """CVSS severity ratings"""
    NONE = 0.0
    LOW = 3.9
    MEDIUM = 6.9
    HIGH = 8.9
    CRITICAL = 9.0


@dataclass
class CVERecord:
    """CVE vulnerability record"""
    cve_id: str
    description: str
    cvss_score: float
    severity: str
    affected_versions: List[str]
    remediation: str
    published_date: str
    last_modified: str
    exploitability: float


class CVEAnalyzer:
    """CVE vulnerability analyzer"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.cve_database = self._initialize_cve_database()
        self.analysis_results = []
        
    def _initialize_cve_database(self) -> List[CVERecord]:
        """Initialize CVE vulnerability database"""
        return [
            CVERecord(
                cve_id="CVE-2023-0001",
                description="Remote code execution in web framework",
                cvss_score=9.8,
                severity="CRITICAL",
                affected_versions=["1.0.0-1.2.5"],
                remediation="Update to version 1.2.6 or later",
                published_date="2023-01-15",
                last_modified="2023-02-20",
                exploitability=0.98
            ),
            CVERecord(
                cve_id="CVE-2023-0002",
                description="SQL injection vulnerability in query parser",
                cvss_score=8.6,
                severity="HIGH",
                affected_versions=["2.0.0-2.1.3"],
                remediation="Apply security patch 2.1.4",
                published_date="2023-02-10",
                last_modified="2023-03-15",
                exploitability=0.92
            ),
            CVERecord(
                cve_id="CVE-2023-0003",
                description="Cross-site scripting (XSS) in user input handling",
                cvss_score=6.1,
                severity="MEDIUM",
                affected_versions=["3.0.0-3.0.4"],
                remediation="Upgrade to version 3.0.5",
                published_date="2023-03-05",
                last_modified="2023-04-10",
                exploitability=0.75
            ),
            CVERecord(
                cve_id="CVE-2023-0004",
                description="Authentication bypass in API endpoint",
                cvss_score=7.5,
                severity="HIGH",
                affected_versions=["4.0.0-4.1.2"],
                remediation="Implement token validation in version 4.1.3",
                published_date="2023-04-01",
                last_modified="2023-05-05",
                exploitability=0.88
            ),
            CVERecord(
                cve_id="CVE-2023-0005",
                description="Privilege escalation through misconfigured permissions",
                cvss_score=8.8,
                severity="HIGH",
                affected_versions=["5.0.0-5.2.1"],
                remediation="Update security policies in version 5.2.2",
                published_date="2023-05-12",
                last_modified="2023-06-18",
                exploitability=0.85
            ),
        ]
    
    def analyze_software(self, software_name: str, version: str) -> Dict[str, Any]:
        """Analyze software for CVE vulnerabilities
        
        Args:
            software_name: Software name
            version: Software version
            
        Returns:
            CVE analysis results
        """
        vulnerabilities = []
        
        for cve in self.cve_database:
            if self._is_version_affected(version, cve.affected_versions):
                vulnerabilities.append(cve)
        
        analysis = {
            "software": software_name,
            "version": version,
            "total_vulnerabilities": len(vulnerabilities),
            "critical_count": sum(1 for v in vulnerabilities if v.severity == "CRITICAL"),
            "high_count": sum(1 for v in vulnerabilities if v.severity == "HIGH"),
            "medium_count": sum(1 for v in vulnerabilities if v.severity == "MEDIUM"),
            "low_count": sum(1 for v in vulnerabilities if v.severity == "LOW"),
            "vulnerabilities": [self._format_cve(v) for v in vulnerabilities],
            "analysis_timestamp": datetime.utcnow().isoformat(),
            "vulnerable": len(vulnerabilities) > 0
        }
        
        self.analysis_results.append(analysis)
        return analysis
    
    def _is_version_affected(self, version: str, affected_ranges: List[str]) -> bool:
        """Check if version is affected by vulnerability
        
        Args:
            version: Version string
            affected_ranges: List of affected version ranges
            
        Returns:
            True if version is affected
        """
        try:
            version_parts = list(map(int, version.split('.')))
        except (ValueError, AttributeError):
            return False
        
        for range_str in affected_ranges:
            if '-' in range_str:
                start, end = range_str.split('-')
                start_parts = list(map(int, start.split('.')))
                end_parts = list(map(int, end.split('.')))
                
                if start_parts <= version_parts <= end_parts:
                    return True
        
        return False
    
    def _format_cve(self, cve: CVERecord) -> Dict[str, Any]:
        """Format CVE record for output
        
        Args:
            cve: CVE record
            
        Returns:
            Formatted CVE data
        """
        return {
            "cve_id": cve.cve_id,
            "description": cve.description,
            "cvss_score": cve.cvss_score,
            "severity": cve.severity,
            "affected_versions": cve.affected_versions,
            "remediation": cve.remediation,
            "published_date": cve.published_date,
            "last_modified": cve.last_modified,
            "exploitability": cve.exploitability,
            "days_since_published": (datetime.utcnow() - datetime.fromisoformat(cve.published_date.replace('Z', '+00:00'))).days
        }
    
    def calculate_cvss_score(self, metrics: Dict[str, str]) -> Tuple[float, str]:
        """Calculate CVSS score from metrics
        
        Args:
            metrics: CVSS metrics
            
        Returns:
            Tuple of (score, severity)
        """
        # Simplified CVSS calculation
        base_score = 0.0
        
        if metrics.get('attack_vector') == 'network':
            base_score += 1.0
        elif metrics.get('attack_vector') == 'adjacent':
            base_score += 0.5
        
        if metrics.get('attack_complexity') == 'low':
            base_score += 1.0
        
        if metrics.get('privileges_required') == 'none':
            base_score += 1.0
        
        if metrics.get('user_interaction') == 'none':
            base_score += 1.0
        
        if metrics.get('scope') == 'changed':
            base_score += 1.0
        
        base_score = base_score * 2.0
        base_score = min(base_score, 10.0)
        
        if base_score >= 9.0:
            severity = "CRITICAL"
        elif base_score >= 7.0:
            severity = "HIGH"
        elif base_score >= 4.0:
            severity = "MEDIUM"
        elif base_score > 0.1:
            severity = "LOW"
        else:
            severity = "NONE"
        
        return base_score, severity
    
    def generate_remediation_plan(self, analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Generate remediation plan for vulnerabilities
        
        Args:
            analysis: CVE analysis results
            
        Returns:
            Remediation plan
        """
        plan = {
            "software": analysis["software"],
            "version": analysis["version"],
            "generated_at": datetime.utcnow().isoformat(),
            "priority_fixes": [],
            "recommended_actions": []
        }
        
        for vuln in analysis["vulnerabilities"]:
            if vuln["severity"] in ["CRITICAL", "HIGH"]:
                plan["priority_fixes"].append({
                    "cve_id": vuln["cve_id"],
                    "remediation": vuln["remediation"],
                    "priority": "URGENT"
                })
        
        plan["recommended_actions"] = [
            f"Update {analysis['software']} to a patched version",
            "Review security advisories regularly",
            "Implement intrusion detection for known exploits",
            "Monitor for suspicious activity"
        ]
        
        return plan
    
    def risk_assessment(self, vulnerabilities: List[Dict]) -> Dict[str, Any]:
        """Perform risk assessment on vulnerabilities
        
        Args:
            vulnerabilities: List of vulnerabilities
            
        Returns:
            Risk assessment
        """
        if not vulnerabilities:
            return {"risk_level": "LOW", "risk_score": 0}
        
        total_risk = 0.0
        for vuln in vulnerabilities:
            risk = (vuln.get("cvss_score", 0) / 10.0) * vuln.get("exploitability", 0.5)
            total_risk += risk
        
        avg_risk = total_risk / len(vulnerabilities)
        
        if avg_risk >= 0.8:
            risk_level = "CRITICAL"
        elif avg_risk >= 0.6:
            risk_level = "HIGH"
        elif avg_risk >= 0.4:
            risk_level = "MEDIUM"
        else:
            risk_level = "LOW"
        
        return {
            "risk_level": risk_level,
            "risk_score": avg_risk,
            "vulnerabilities_count": len(vulnerabilities),
            "assessment_timestamp": datetime.utcnow().isoformat()
        }
