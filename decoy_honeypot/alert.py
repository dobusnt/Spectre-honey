"""Alerting backends for honeypot events."""

import json
import smtplib
import socket
from datetime import datetime
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from typing import Dict, Any, Optional
import requests
from decoy_honeypot.config import AlertConfig


class AlertManager:
    """Manages alerting to multiple backends."""
    
    def __init__(self, config: AlertConfig):
        """Initialize alert manager.
        
        Args:
            config: AlertConfig instance
        """
        self.config = config
    
    def send_alert(self, event_data: Dict[str, Any]) -> Dict[str, bool]:
        """Send alert to all enabled backends.
        
        Args:
            event_data: Event data dictionary
            
        Returns:
            Dictionary with backend names as keys and success status as values
        """
        results = {}
        
        if self.config.webhook_enabled and self.config.webhook_url:
            results["webhook"] = self._send_webhook(event_data)
        
        if self.config.email_enabled:
            results["email"] = self._send_email(event_data)
        
        if self.config.syslog_enabled and self.config.syslog_host:
            results["syslog"] = self._send_syslog(event_data)
        
        return results
    
    def _send_webhook(self, event_data: Dict[str, Any]) -> bool:
        """Send alert via HTTP webhook.
        
        Args:
            event_data: Event data dictionary
            
        Returns:
            True if successful, False otherwise
        """
        try:
            response = requests.post(
                self.config.webhook_url,
                json=event_data,
                headers={"Content-Type": "application/json"},
                timeout=10
            )
            response.raise_for_status()
            return True
        except Exception:
            return False
    
    def _send_email(self, event_data: Dict[str, Any]) -> bool:
        """Send alert via SMTP email.
        
        Args:
            event_data: Event data dictionary
            
        Returns:
            True if successful, False otherwise
        """
        if not all([self.config.email_smtp_server, self.config.email_from, self.config.email_to]):
            return False
        
        try:
            # Create message
            msg = MIMEMultipart()
            msg["From"] = self.config.email_from
            msg["To"] = self.config.email_to
            msg["Subject"] = f"Decoy Honeypot Alert: {event_data.get('event_type', 'Unknown')}"
            
            # Create email body
            body = f"""
Decoy Honeypot Alert

Event Type: {event_data.get('event_type', 'Unknown')}
Timestamp: {event_data.get('timestamp', 'Unknown')}
Decoy Path: {event_data.get('decoy_path', 'Unknown')}
Decoy ID: {event_data.get('decoy_id', 'Unknown')}

Process Information:
  - Name: {event_data.get('process_name', 'Unknown')}
  - PID: {event_data.get('process_pid', 'Unknown')}
  - Command Line: {event_data.get('process_cmdline', 'Unknown')}

User Account: {event_data.get('user_account', 'Unknown')}
Hostname: {event_data.get('hostname', 'Unknown')}
Host IPs: {', '.join(event_data.get('host_ips', []))}

File Hashes:
  - Before: {event_data.get('file_hash_before', 'N/A')}
  - After: {event_data.get('file_hash_after', 'N/A')}

Anomaly Flags: {', '.join(event_data.get('anomaly_flags', [])) or 'None'}

Full Event Data:
{json.dumps(event_data, indent=2)}
"""
            
            msg.attach(MIMEText(body, "plain"))
            
            # Send email
            with smtplib.SMTP(self.config.email_smtp_server, self.config.email_smtp_port) as server:
                if self.config.email_username and self.config.email_password:
                    server.starttls()
                    server.login(self.config.email_username, self.config.email_password)
                server.send_message(msg)
            
            return True
        except Exception:
            return False
    
    def _send_syslog(self, event_data: Dict[str, Any]) -> bool:
        """Send alert via syslog.
        
        Args:
            event_data: Event data dictionary
            
        Returns:
            True if successful, False otherwise
        """
        try:
            # Create syslog message (RFC 3164 format)
            timestamp = datetime.utcnow().strftime("%b %d %H:%M:%S")
            hostname = event_data.get("hostname", "unknown")
            facility = 16  # Local use 0
            severity = 2  # Critical
            priority = (facility << 3) | severity
            
            message = json.dumps(event_data)
            syslog_msg = f"<{priority}>{timestamp} {hostname} decoy-honeypot: {message}"
            
            # Send via UDP
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.sendto(syslog_msg.encode(), (self.config.syslog_host, self.config.syslog_port))
            sock.close()
            
            return True
        except Exception:
            return False

