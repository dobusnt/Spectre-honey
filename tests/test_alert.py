"""Tests for alert module."""

import pytest
from unittest.mock import Mock, patch, MagicMock
from decoy_honeypot.alert import AlertManager
from decoy_honeypot.config import AlertConfig


@pytest.fixture
def alert_config():
    """Create test alert config."""
    return AlertConfig(
        webhook_url="http://localhost:8000/webhook",
        webhook_enabled=True,
        email_enabled=False,
        syslog_enabled=False,
    )


@pytest.fixture
def event_data():
    """Create sample event data."""
    return {
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "opened",
        "decoy_path": "/tmp/test_decoy.txt",
        "decoy_id": "test-123",
        "process_name": "test_process",
        "process_pid": 1234,
        "process_cmdline": "test_command",
        "user_account": "testuser",
        "hostname": "testhost",
        "host_ips": ["192.168.1.1"],
        "file_hash_before": None,
        "file_hash_after": "abc123",
        "anomaly_flags": [],
    }


def test_webhook_alert(alert_config, event_data):
    """Test webhook alerting."""
    manager = AlertManager(alert_config)
    
    with patch("decoy_honeypot.alert.requests.post") as mock_post:
        mock_response = MagicMock()
        mock_response.raise_for_status = Mock()
        mock_post.return_value = mock_response
        
        results = manager.send_alert(event_data)
        
        assert results["webhook"] is True
        mock_post.assert_called_once()
        call_args = mock_post.call_args
        assert call_args[0][0] == alert_config.webhook_url
        assert call_args[1]["json"] == event_data


def test_email_alert(event_data):
    """Test email alerting."""
    config = AlertConfig(
        email_enabled=True,
        email_smtp_server="smtp.example.com",
        email_smtp_port=587,
        email_from="alerts@example.com",
        email_to="admin@example.com",
        email_username="user",
        email_password="pass",
    )
    
    manager = AlertManager(config)
    
    with patch("smtplib.SMTP") as mock_smtp:
        mock_server = MagicMock()
        mock_smtp.return_value.__enter__.return_value = mock_server
        
        results = manager.send_alert(event_data)
        
        assert results["email"] is True
        mock_smtp.assert_called_once_with("smtp.example.com", 587)


def test_syslog_alert(event_data):
    """Test syslog alerting."""
    config = AlertConfig(
        syslog_enabled=True,
        syslog_host="localhost",
        syslog_port=514,
    )
    
    manager = AlertManager(config)
    
    with patch("socket.socket") as mock_socket:
        mock_sock = MagicMock()
        mock_socket.return_value = mock_sock
        
        results = manager.send_alert(event_data)
        
        assert results["syslog"] is True
        mock_sock.sendto.assert_called_once()


def test_alert_disabled(event_data):
    """Test that disabled alerts don't send."""
    config = AlertConfig(
        webhook_enabled=False,
        email_enabled=False,
        syslog_enabled=False,
    )
    
    manager = AlertManager(config)
    results = manager.send_alert(event_data)
    
    assert len(results) == 0

