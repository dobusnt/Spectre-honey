"""Configuration management for the decoy honeypot."""

import os
import yaml
from pathlib import Path
from typing import Dict, Any, Optional, List
from dataclasses import dataclass, field


@dataclass
class AlertConfig:
    """Configuration for alerting backends."""
    webhook_url: Optional[str] = None
    webhook_enabled: bool = False
    email_smtp_server: Optional[str] = None
    email_smtp_port: int = 587
    email_from: Optional[str] = None
    email_to: Optional[str] = None
    email_enabled: bool = False
    email_username: Optional[str] = None
    email_password: Optional[str] = None
    syslog_host: Optional[str] = None
    syslog_port: int = 514
    syslog_enabled: bool = False


@dataclass
class WebUIConfig:
    """Configuration for the web dashboard."""
    enabled: bool = False
    host: str = "127.0.0.1"
    port: int = 5000
    auth_token: Optional[str] = None


@dataclass
class DecoyTemplate:
    """Template for generating decoy files."""
    name: str
    type: str  # doc, spreadsheet, code, credentials, database
    content: str
    extension: str
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Config:
    """Main configuration class."""
    # Database
    db_path: str = "decoy_honeypot.db"
    encryption_key_path: str = ".decoy_key"
    
    # Decoy settings
    target_directories: List[str] = field(default_factory=lambda: ["./decoys"])
    decoy_templates_path: str = "decoys.yml"
    
    # Monitoring
    monitor_enabled: bool = True
    monitor_interval: float = 1.0
    
    # Alerting
    alerts: AlertConfig = field(default_factory=AlertConfig)
    
    # Web UI
    webui: WebUIConfig = field(default_factory=WebUIConfig)
    
    # Anomaly detection
    anomaly_detection_enabled: bool = False
    anomaly_threshold_pid_accesses: int = 5
    anomaly_threshold_network_delay: int = 30  # seconds
    
    @classmethod
    def from_file(cls, config_path: str) -> "Config":
        """Load configuration from YAML file."""
        if not os.path.exists(config_path):
            raise FileNotFoundError(f"Config file not found: {config_path}")
        
        with open(config_path, "r") as f:
            data = yaml.safe_load(f) or {}
        
        config = cls()
        
        # Database
        if "database" in data:
            db_data = data["database"]
            config.db_path = db_data.get("path", config.db_path)
            config.encryption_key_path = db_data.get("encryption_key_path", config.encryption_key_path)
        
        # Decoy settings
        if "decoys" in data:
            decoy_data = data["decoys"]
            config.target_directories = decoy_data.get("target_directories", config.target_directories)
            config.decoy_templates_path = decoy_data.get("templates_path", config.decoy_templates_path)
        
        # Monitoring
        if "monitoring" in data:
            monitor_data = data["monitoring"]
            config.monitor_enabled = monitor_data.get("enabled", config.monitor_enabled)
            config.monitor_interval = monitor_data.get("interval", config.monitor_interval)
        
        # Alerting
        if "alerts" in data:
            alert_data = data["alerts"]
            config.alerts = AlertConfig(
                webhook_url=alert_data.get("webhook_url"),
                webhook_enabled=alert_data.get("webhook_enabled", False),
                email_smtp_server=alert_data.get("email_smtp_server"),
                email_smtp_port=alert_data.get("email_smtp_port", 587),
                email_from=alert_data.get("email_from"),
                email_to=alert_data.get("email_to"),
                email_enabled=alert_data.get("email_enabled", False),
                email_username=alert_data.get("email_username"),
                email_password=alert_data.get("email_password"),
                syslog_host=alert_data.get("syslog_host"),
                syslog_port=alert_data.get("syslog_port", 514),
                syslog_enabled=alert_data.get("syslog_enabled", False),
            )
        
        # Web UI
        if "webui" in data:
            webui_data = data["webui"]
            config.webui = WebUIConfig(
                enabled=webui_data.get("enabled", False),
                host=webui_data.get("host", "127.0.0.1"),
                port=webui_data.get("port", 5000),
                auth_token=webui_data.get("auth_token"),
            )
        
        # Anomaly detection
        if "anomaly_detection" in data:
            anomaly_data = data["anomaly_detection"]
            config.anomaly_detection_enabled = anomaly_data.get("enabled", False)
            config.anomaly_threshold_pid_accesses = anomaly_data.get("threshold_pid_accesses", 5)
            config.anomaly_threshold_network_delay = anomaly_data.get("threshold_network_delay", 30)
        
        return config
    
    def to_file(self, config_path: str) -> None:
        """Save configuration to YAML file."""
        data = {
            "database": {
                "path": self.db_path,
                "encryption_key_path": self.encryption_key_path,
            },
            "decoys": {
                "target_directories": self.target_directories,
                "templates_path": self.decoy_templates_path,
            },
            "monitoring": {
                "enabled": self.monitor_enabled,
                "interval": self.monitor_interval,
            },
            "alerts": {
                "webhook_url": self.alerts.webhook_url,
                "webhook_enabled": self.alerts.webhook_enabled,
                "email_smtp_server": self.alerts.email_smtp_server,
                "email_smtp_port": self.alerts.email_smtp_port,
                "email_from": self.alerts.email_from,
                "email_to": self.alerts.email_to,
                "email_enabled": self.alerts.email_enabled,
                "syslog_host": self.alerts.syslog_host,
                "syslog_port": self.alerts.syslog_port,
                "syslog_enabled": self.alerts.syslog_enabled,
            },
            "webui": {
                "enabled": self.webui.enabled,
                "host": self.webui.host,
                "port": self.webui.port,
                "auth_token": self.webui.auth_token,
            },
            "anomaly_detection": {
                "enabled": self.anomaly_detection_enabled,
                "threshold_pid_accesses": self.anomaly_threshold_pid_accesses,
                "threshold_network_delay": self.anomaly_threshold_network_delay,
            },
        }
        
        with open(config_path, "w") as f:
            yaml.dump(data, f, default_flow_style=False, sort_keys=False)

