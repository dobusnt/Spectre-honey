"""Tests for forensics module."""

import pytest
from unittest.mock import patch, MagicMock
from decoy_honeypot.forensics import (
    get_hostname, get_host_ips, get_user_account,
    get_process_info, calculate_file_hash
)


def test_get_hostname():
    """Test getting hostname."""
    hostname = get_hostname()
    assert hostname is not None
    assert isinstance(hostname, str)


def test_get_host_ips():
    """Test getting host IPs."""
    ips = get_host_ips()
    assert isinstance(ips, list)
    # Should not include localhost
    assert "127.0.0.1" not in ips
    assert "::1" not in ips


def test_get_user_account():
    """Test getting user account."""
    account = get_user_account()
    assert account is not None
    assert isinstance(account, str)


def test_get_process_info_none():
    """Test getting process info with None PID."""
    info = get_process_info(None)
    assert info["process_name"] is None
    assert info["process_pid"] is None
    assert info["process_cmdline"] is None


def test_get_process_info_valid():
    """Test getting process info with valid PID."""
    with patch("decoy_honeypot.forensics.psutil.Process") as mock_process:
        mock_proc = MagicMock()
        mock_proc.name.return_value = "test_process"
        mock_proc.cmdline.return_value = ["test", "command"]
        mock_process.return_value = mock_proc
        
        info = get_process_info(1234)
        
        assert info["process_name"] == "test_process"
        assert info["process_pid"] == 1234
        assert info["process_cmdline"] == "test command"


def test_calculate_file_hash_nonexistent():
    """Test calculating hash of non-existent file."""
    hash_value = calculate_file_hash("/nonexistent/file.txt")
    assert hash_value is None


def test_calculate_file_hash_existent(tmp_path):
    """Test calculating hash of existing file."""
    test_file = tmp_path / "test.txt"
    test_file.write_text("test content")
    
    hash_value = calculate_file_hash(str(test_file))
    assert hash_value is not None
    assert isinstance(hash_value, str)
    assert len(hash_value) == 64  # SHA-256 hex length

