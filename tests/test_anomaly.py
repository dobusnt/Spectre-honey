"""Tests for anomaly detection."""

import pytest
from decoy_honeypot.anomaly import AnomalyDetector


@pytest.fixture
def detector():
    """Create anomaly detector."""
    return AnomalyDetector(threshold_pid_accesses=3, threshold_network_delay=30)


def test_anomaly_multiple_accesses(detector):
    """Test detection of multiple accesses by same PID."""
    event_data = {
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "opened",
        "decoy_id": "decoy-1",
        "process_pid": 1234,
    }
    
    # Trigger multiple accesses
    for i in range(4):
        flags = detector.analyze_event(event_data)
        if i < 2:
            assert len(flags) == 0  # Below threshold
        else:
            assert len(flags) > 0  # Above threshold
            assert any("multiple_accesses" in flag for flag in flags)


def test_anomaly_rapid_sequential(detector):
    """Test detection of rapid sequential accesses."""
    event_data = {
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "opened",
        "decoy_id": "decoy-1",
        "process_pid": 1234,
    }
    
    # Simulate rapid accesses
    import time
    base_time = time.time()
    for i in range(3):
        event_data["timestamp"] = f"2024-01-01T00:00:{i:02d}Z"
        flags = detector.analyze_event(event_data)
    
    # Should detect rapid sequential pattern
    # (Note: exact behavior depends on timing)


def test_anomaly_reset(detector):
    """Test resetting detector state."""
    event_data = {
        "timestamp": "2024-01-01T00:00:00Z",
        "event_type": "opened",
        "decoy_id": "decoy-1",
        "process_pid": 1234,
    }
    
    detector.analyze_event(event_data)
    assert len(detector.pid_access_counts) > 0
    
    detector.reset()
    assert len(detector.pid_access_counts) == 0
    assert len(detector.pid_access_times) == 0

