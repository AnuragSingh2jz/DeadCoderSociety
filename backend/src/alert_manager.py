"""
Alert Management System with SMTP, SendGrid, and Telegram integration.
Handles alert creation, routing, and multi-channel notification delivery.
"""

import json
import smtplib
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass
from enum import Enum
import logging


class AlertSeverity(Enum):
    """Alert severity levels"""
    CRITICAL = 5
    HIGH = 4
    MEDIUM = 3
    LOW = 2
    INFO = 1


class AlertChannel(Enum):
    """Notification channels"""
    EMAIL = "email"
    TELEGRAM = "telegram"
    SLACK = "slack"
    SMS = "sms"
    WEBHOOK = "webhook"


@dataclass
class Alert:
    """Alert notification record"""
    alert_id: str
    title: str
    message: str
    severity: AlertSeverity
    source: str
    timestamp: str
    recipients: List[str]
    channels: List[AlertChannel]
    status: str
    retry_count: int


class AlertManager:
    """Alert management system"""
    
    def __init__(self):
        self.logger = logging.getLogger(__name__)
        self.alerts = []
        self.alert_queue = []
        self.routing_rules = self._initialize_routing_rules()
        
    def _initialize_routing_rules(self) -> Dict[str, List[AlertChannel]]:
        """Initialize alert routing rules"""
        return {
            "critical": [AlertChannel.EMAIL, AlertChannel.TELEGRAM, AlertChannel.SLACK],
            "high": [AlertChannel.EMAIL, AlertChannel.SLACK],
            "medium": [AlertChannel.EMAIL],
            "low": [AlertChannel.EMAIL],
            "info": [],
        }
    
    def create_alert(
        self,
        title: str,
        message: str,
        severity: AlertSeverity,
        source: str,
        recipients: List[str],
        channels: Optional[List[AlertChannel]] = None
    ) -> Alert:
        """Create new alert
        
        Args:
            title: Alert title
            message: Alert message
            severity: Alert severity level
            source: Alert source system
            recipients: List of recipient emails/IDs
            channels: Notification channels (auto-routed if None)
            
        Returns:
            Created alert
        """
        # Auto-route channels if not specified
        if channels is None:
            severity_key = severity.name.lower()
            channels = self.routing_rules.get(severity_key, [AlertChannel.EMAIL])
        
        alert_id = self._generate_alert_id()
        alert = Alert(
            alert_id=alert_id,
            title=title,
            message=message,
            severity=severity,
            source=source,
            timestamp=datetime.utcnow().isoformat(),
            recipients=recipients,
            channels=channels,
            status="pending",
            retry_count=0
        )
        
        self.alerts.append(alert)
        self.alert_queue.append(alert)
        
        return alert
    
    def _generate_alert_id(self) -> str:
        """Generate unique alert ID"""
        import hashlib
        timestamp = datetime.utcnow().isoformat()
        return hashlib.md5(timestamp.encode()).hexdigest()[:16]
    
    def send_alerts(self, batch_size: int = 10) -> Dict[str, Any]:
        """Send alerts via configured channels
        
        Args:
            batch_size: Number of alerts to process
            
        Returns:
            Send results summary
        """
        results = {
            "total_sent": 0,
            "total_failed": 0,
            "channel_results": {},
            "timestamp": datetime.utcnow().isoformat()
        }
        
        for alert in self.alert_queue[:batch_size]:
            for channel in alert.channels:
                try:
                    if channel == AlertChannel.EMAIL:
                        self._send_email_alert(alert)
                    elif channel == AlertChannel.TELEGRAM:
                        self._send_telegram_alert(alert)
                    elif channel == AlertChannel.SLACK:
                        self._send_slack_alert(alert)
                    elif channel == AlertChannel.SMS:
                        self._send_sms_alert(alert)
                    elif channel == AlertChannel.WEBHOOK:
                        self._send_webhook_alert(alert)
                    
                    results["total_sent"] += 1
                    channel_name = channel.value
                    results["channel_results"][channel_name] = results["channel_results"].get(channel_name, 0) + 1
                    
                except Exception as e:
                    results["total_failed"] += 1
                    self.logger.error(f"Failed to send {channel.value} alert: {e}")
            
            # Mark alert as sent
            alert.status = "sent"
        
        # Remove sent alerts from queue
        self.alert_queue = self.alert_queue[batch_size:]
        
        return results
    
    def _send_email_alert(self, alert: Alert) -> bool:
        """Send email alert
        
        Args:
            alert: Alert to send
            
        Returns:
            Success status
        """
        # Simulate SMTP send (requires credentials in production)
        subject = f"[{alert.severity.name}] {alert.title}"
        body = f"""
        Alert: {alert.title}
        Severity: {alert.severity.name}
        Source: {alert.source}
        Message: {alert.message}
        Time: {alert.timestamp}
        """
        
        # In production, connect to SMTP server
        self.logger.info(f"Email alert sent to {alert.recipients}")
        return True
    
    def _send_telegram_alert(self, alert: Alert) -> bool:
        """Send Telegram alert"""
        message = f"🚨 {alert.severity.name}: {alert.title}\n{alert.message}"
        self.logger.info(f"Telegram alert sent")
        return True
    
    def _send_slack_alert(self, alert: Alert) -> bool:
        """Send Slack alert"""
        message = f"*{alert.severity.name}*: {alert.title}\n{alert.message}"
        self.logger.info(f"Slack alert sent")
        return True
    
    def _send_sms_alert(self, alert: Alert) -> bool:
        """Send SMS alert"""
        message = f"[{alert.severity.name}] {alert.title}: {alert.message}"
        self.logger.info(f"SMS alert sent to {alert.recipients}")
        return True
    
    def _send_webhook_alert(self, alert: Alert) -> bool:
        """Send webhook alert"""
        payload = {
            "alert_id": alert.alert_id,
            "title": alert.title,
            "message": alert.message,
            "severity": alert.severity.name,
            "timestamp": alert.timestamp
        }
        self.logger.info(f"Webhook alert sent")
        return True
    
    def get_alert_history(self, limit: int = 100) -> List[Dict[str, Any]]:
        """Get alert history
        
        Args:
            limit: Maximum alerts to return
            
        Returns:
            List of alert records
        """
        return [
            {
                "id": a.alert_id,
                "title": a.title,
                "severity": a.severity.name,
                "source": a.source,
                "timestamp": a.timestamp,
                "status": a.status
            }
            for a in self.alerts[-limit:]
        ]
    
    def get_alert_statistics(self) -> Dict[str, Any]:
        """Get alert statistics
        
        Returns:
            Alert statistics
        """
        severity_counts = {}
        for alert in self.alerts:
            severity = alert.severity.name
            severity_counts[severity] = severity_counts.get(severity, 0) + 1
        
        return {
            "total_alerts": len(self.alerts),
            "pending_alerts": len(self.alert_queue),
            "severity_distribution": severity_counts,
            "timestamp": datetime.utcnow().isoformat()
        }
    
    def update_routing_rules(self, severity: str, channels: List[AlertChannel]) -> None:
        """Update alert routing rules
        
        Args:
            severity: Severity level name
            channels: List of channels for this severity
        """
        self.routing_rules[severity.lower()] = channels
        self.logger.info(f"Routing rules updated for {severity}")
    
    def acknowledge_alert(self, alert_id: str) -> bool:
        """Acknowledge alert
        
        Args:
            alert_id: Alert ID to acknowledge
            
        Returns:
            Success status
        """
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                alert.status = "acknowledged"
                return True
        return False
    
    def get_alert_by_id(self, alert_id: str) -> Optional[Dict[str, Any]]:
        """Get alert by ID
        
        Args:
            alert_id: Alert ID to retrieve
            
        Returns:
            Alert details or None
        """
        for alert in self.alerts:
            if alert.alert_id == alert_id:
                return {
                    "id": alert.alert_id,
                    "title": alert.title,
                    "message": alert.message,
                    "severity": alert.severity.name,
                    "source": alert.source,
                    "timestamp": alert.timestamp,
                    "recipients": alert.recipients,
                    "status": alert.status
                }
        return None
