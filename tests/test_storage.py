"""Tests for storage module."""

import os
import tempfile
import pytest
from decoy_honeypot.storage import EncryptedStorage


@pytest.fixture
def temp_db():
    """Create temporary database for testing."""
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "test.db")
        key_path = os.path.join(tmpdir, ".key")
        storage = EncryptedStorage(db_path, key_path)
        yield storage
        # Cleanup handled by tempfile


def test_storage_init(temp_db):
    """Test storage initialization."""
    assert temp_db is not None
    assert os.path.exists(temp_db.db_path)


def test_register_decoy(temp_db):
    """Test decoy registration."""
    decoy_id = "test-decoy-123"
    path = "/tmp/test_decoy.txt"
    template_name = "test_template"
    initial_hash = "abc123"
    
    temp_db.register_decoy(decoy_id, path, template_name, initial_hash)
    
    decoy_info = temp_db.get_decoy_by_path(path)
    assert decoy_info is not None
    assert decoy_info["id"] == decoy_id
    assert decoy_info["template_name"] == template_name
    assert decoy_info["initial_hash"] == initial_hash


def test_record_event(temp_db):
    """Test event recording."""
    event_data = {
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "opened",
        "decoy_path": "/tmp/test_decoy.txt",
        "decoy_id": "test-decoy-123",
        "process_name": "test_process",
        "process_pid": 1234,
        "process_cmdline": "test_command",
        "user_account": "testuser",
        "source_path": None,
        "hostname": "testhost",
        "host_ips": ["192.168.1.1"],
        "file_hash_before": None,
        "file_hash_after": "def456",
        "metadata": {},
        "anomaly_flags": [],
    }
    
    event_id = temp_db.record_event(event_data)
    assert event_id > 0


def test_get_recent_events(temp_db):
    """Test getting recent events."""
    # Register a decoy first
    temp_db.register_decoy("test-1", "/tmp/test1.txt", "template1", "hash1")
    
    # Record some events
    for i in range(5):
        event_data = {
            "timestamp": f"2024-01-01T00:00:{i:02d}Z",
            "event_type": "opened",
            "decoy_path": "/tmp/test1.txt",
            "decoy_id": "test-1",
            "process_name": "test_process",
            "process_pid": 1234,
            "process_cmdline": None,
            "user_account": "testuser",
            "source_path": None,
            "hostname": "testhost",
            "host_ips": [],
            "file_hash_before": None,
            "file_hash_after": None,
            "metadata": {},
            "anomaly_flags": [],
        }
        temp_db.record_event(event_data)
    
    events = temp_db.get_recent_events(limit=3)
    assert len(events) == 3
    assert events[0]["event_type"] == "opened"


def test_export_events_json(temp_db):
    """Test exporting events to JSON."""
    # Register and record an event
    temp_db.register_decoy("test-1", "/tmp/test1.txt", "template1", "hash1")
    
    event_data = {
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "opened",
        "decoy_path": "/tmp/test1.txt",
        "decoy_id": "test-1",
        "process_name": "test_process",
        "process_pid": 1234,
        "process_cmdline": None,
        "user_account": "testuser",
        "source_path": None,
        "hostname": "testhost",
        "host_ips": [],
        "file_hash_before": None,
        "file_hash_after": None,
        "metadata": {},
        "anomaly_flags": [],
    }
    temp_db.record_event(event_data)
    
    with tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False) as f:
        output_path = f.name
    
    try:
        count = temp_db.export_events_json(output_path)
        assert count == 1
        assert os.path.exists(output_path)
        
        import json
        with open(output_path, "r") as f:
            data = json.load(f)
            assert len(data) == 1
            assert data[0]["event_type"] == "opened"
    finally:
        os.unlink(output_path)


def test_get_statistics(temp_db):
    """Test getting statistics."""
    # Register decoys and record events
    temp_db.register_decoy("test-1", "/tmp/test1.txt", "template1", "hash1")
    temp_db.register_decoy("test-2", "/tmp/test2.txt", "template2", "hash2")
    
    for event_type in ["opened", "modified", "deleted"]:
        event_data = {
            "timestamp": "2024-01-01T00:00:00Z",
            "event_type": event_type,
            "decoy_path": "/tmp/test1.txt",
            "decoy_id": "test-1",
            "process_name": None,
            "process_pid": None,
            "process_cmdline": None,
            "user_account": "testuser",
            "source_path": None,
            "hostname": "testhost",
            "host_ips": [],
            "file_hash_before": None,
            "file_hash_after": None,
            "metadata": {},
            "anomaly_flags": [],
        }
        temp_db.record_event(event_data)
    
    stats = temp_db.get_statistics()
    assert stats["total_decoys"] == 2
    assert stats["total_events"] == 3
    assert "opened" in stats["events_by_type"]
    assert stats["events_by_type"]["opened"] == 1

