"""
Database Manager for LogSentinel-Pro.
Handles SQLite/PostgreSQL operations for threats, alerts, and events.
"""

import sqlite3
from datetime import datetime
from typing import Dict, List, Any, Optional, Tuple
from dataclasses import dataclass
import logging


@dataclass
class DatabaseConfig:
    """Database configuration"""
    db_type: str  # "sqlite" or "postgresql"
    host: str
    port: int
    database: str
    username: Optional[str] = None
    password: Optional[str] = None


class DatabaseManager:
    """Database operations manager"""
    
    def __init__(self, db_type: str = "sqlite", db_path: str = "logsentinel.db"):
        self.logger = logging.getLogger(__name__)
        self.db_type = db_type
        self.db_path = db_path
        self.connection = None
        self.cursor = None
        
    def connect(self) -> bool:
        """Establish database connection
        
        Returns:
            Success status
        """
        try:
            if self.db_type == "sqlite":
                self.connection = sqlite3.connect(self.db_path)
                self.cursor = self.connection.cursor()
            else:
                # PostgreSQL connection would go here
                pass
            
            self.logger.info(f"Connected to {self.db_type} database")
            return True
        except Exception as e:
            self.logger.error(f"Database connection failed: {e}")
            return False
    
    def initialize_schema(self) -> bool:
        """Initialize database schema
        
        Returns:
            Success status
        """
        try:
            # Threats table
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS threats (
                    id TEXT PRIMARY KEY,
                    threat_name TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    confidence REAL NOT NULL,
                    log_content TEXT,
                    source TEXT,
                    timestamp TEXT NOT NULL,
                    status TEXT DEFAULT 'new'
                )
            """)
            
            # Alerts table
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS alerts (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    message TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    recipients TEXT,
                    channels TEXT,
                    status TEXT DEFAULT 'pending',
                    timestamp TEXT NOT NULL
                )
            """)
            
            # Events table
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    description TEXT,
                    user TEXT,
                    ip_address TEXT,
                    timestamp TEXT NOT NULL
                )
            """)
            
            # CVE Vulnerabilities table
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id TEXT PRIMARY KEY,
                    cve_id TEXT UNIQUE NOT NULL,
                    software TEXT NOT NULL,
                    version TEXT NOT NULL,
                    cvss_score REAL NOT NULL,
                    severity TEXT NOT NULL,
                    remediation TEXT,
                    discovered_date TEXT,
                    status TEXT DEFAULT 'open'
                )
            """)
            
            # Compliance records table
            self.cursor.execute("""
                CREATE TABLE IF NOT EXISTS compliance_records (
                    id TEXT PRIMARY KEY,
                    framework TEXT NOT NULL,
                    control_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    evidence TEXT,
                    audit_date TEXT NOT NULL,
                    notes TEXT
                )
            """)
            
            self.connection.commit()
            self.logger.info("Database schema initialized")
            return True
        except Exception as e:
            self.logger.error(f"Schema initialization failed: {e}")
            return False
    
    def insert_threat(self, threat_data: Dict[str, Any]) -> bool:
        """Insert threat record
        
        Args:
            threat_data: Threat information
            
        Returns:
            Success status
        """
        try:
            self.cursor.execute("""
                INSERT INTO threats (id, threat_name, severity, confidence, log_content, source, timestamp, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                threat_data["id"],
                threat_data["threat_name"],
                threat_data["severity"],
                threat_data["confidence"],
                threat_data.get("log_content"),
                threat_data.get("source"),
                threat_data["timestamp"],
                threat_data.get("status", "new")
            ))
            self.connection.commit()
            return True
        except Exception as e:
            self.logger.error(f"Insert threat failed: {e}")
            return False
    
    def insert_alert(self, alert_data: Dict[str, Any]) -> bool:
        """Insert alert record
        
        Args:
            alert_data: Alert information
            
        Returns:
            Success status
        """
        try:
            self.cursor.execute("""
                INSERT INTO alerts (id, title, message, severity, recipients, channels, status, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert_data["id"],
                alert_data["title"],
                alert_data["message"],
                alert_data["severity"],
                ",".join(alert_data.get("recipients", [])),
                ",".join(alert_data.get("channels", [])),
                alert_data.get("status", "pending"),
                alert_data["timestamp"]
            ))
            self.connection.commit()
            return True
        except Exception as e:
            self.logger.error(f"Insert alert failed: {e}")
            return False
    
    def insert_vulnerability(self, cve_data: Dict[str, Any]) -> bool:
        """Insert vulnerability record
        
        Args:
            cve_data: CVE information
            
        Returns:
            Success status
        """
        try:
            self.cursor.execute("""
                INSERT INTO vulnerabilities (id, cve_id, software, version, cvss_score, severity, remediation, discovered_date, status)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                cve_data["id"],
                cve_data["cve_id"],
                cve_data["software"],
                cve_data["version"],
                cve_data["cvss_score"],
                cve_data["severity"],
                cve_data.get("remediation"),
                cve_data.get("discovered_date"),
                cve_data.get("status", "open")
            ))
            self.connection.commit()
            return True
        except Exception as e:
            self.logger.error(f"Insert vulnerability failed: {e}")
            return False
    
    def query_threats(self, limit: int = 100, severity: Optional[str] = None) -> List[Dict[str, Any]]:
        """Query threats
        
        Args:
            limit: Number of records to return
            severity: Filter by severity (optional)
            
        Returns:
            List of threat records
        """
        try:
            query = "SELECT * FROM threats"
            params = []
            
            if severity:
                query += " WHERE severity = ?"
                params.append(severity)
            
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            self.cursor.execute(query, params)
            columns = [description[0] for description in self.cursor.description]
            
            return [
                dict(zip(columns, row))
                for row in self.cursor.fetchall()
            ]
        except Exception as e:
            self.logger.error(f"Query threats failed: {e}")
            return []
    
    def query_alerts(self, limit: int = 50, status: Optional[str] = None) -> List[Dict[str, Any]]:
        """Query alerts
        
        Args:
            limit: Number of records to return
            status: Filter by status (optional)
            
        Returns:
            List of alert records
        """
        try:
            query = "SELECT * FROM alerts"
            params = []
            
            if status:
                query += " WHERE status = ?"
                params.append(status)
            
            query += " ORDER BY timestamp DESC LIMIT ?"
            params.append(limit)
            
            self.cursor.execute(query, params)
            columns = [description[0] for description in self.cursor.description]
            
            return [
                dict(zip(columns, row))
                for row in self.cursor.fetchall()
            ]
        except Exception as e:
            self.logger.error(f"Query alerts failed: {e}")
            return []
    
    def query_vulnerabilities(self, software: Optional[str] = None) -> List[Dict[str, Any]]:
        """Query vulnerabilities
        
        Args:
            software: Filter by software name (optional)
            
        Returns:
            List of vulnerability records
        """
        try:
            query = "SELECT * FROM vulnerabilities"
            params = []
            
            if software:
                query += " WHERE software = ?"
                params.append(software)
            
            query += " ORDER BY cvss_score DESC"
            
            self.cursor.execute(query, params)
            columns = [description[0] for description in self.cursor.description]
            
            return [
                dict(zip(columns, row))
                for row in self.cursor.fetchall()
            ]
        except Exception as e:
            self.logger.error(f"Query vulnerabilities failed: {e}")
            return []
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics
        
        Returns:
            Statistics summary
        """
        try:
            self.cursor.execute("SELECT COUNT(*) FROM threats")
            threat_count = self.cursor.fetchone()[0]
            
            self.cursor.execute("SELECT COUNT(*) FROM alerts")
            alert_count = self.cursor.fetchone()[0]
            
            self.cursor.execute("SELECT COUNT(*) FROM vulnerabilities")
            vuln_count = self.cursor.fetchone()[0]
            
            self.cursor.execute("SELECT COUNT(*) FROM events")
            event_count = self.cursor.fetchone()[0]
            
            return {
                "threats": threat_count,
                "alerts": alert_count,
                "vulnerabilities": vuln_count,
                "events": event_count,
                "database_type": self.db_type,
                "timestamp": datetime.utcnow().isoformat()
            }
        except Exception as e:
            self.logger.error(f"Get statistics failed: {e}")
            return {}
    
    def update_threat_status(self, threat_id: str, status: str) -> bool:
        """Update threat status
        
        Args:
            threat_id: Threat ID
            status: New status
            
        Returns:
            Success status
        """
        try:
            self.cursor.execute("UPDATE threats SET status = ? WHERE id = ?", (status, threat_id))
            self.connection.commit()
            return True
        except Exception as e:
            self.logger.error(f"Update threat status failed: {e}")
            return False
    
    def close(self) -> None:
        """Close database connection"""
        if self.connection:
            self.connection.close()
            self.logger.info("Database connection closed")
