"""Anomaly detection for honeypot events."""

import time
from typing import Dict, Any, List, Optional
from collections import defaultdict
from datetime import datetime, timedelta


class AnomalyDetector:
    """Detects anomalous access patterns."""
    
    def __init__(self, threshold_pid_accesses: int = 5, threshold_network_delay: int = 30):
        """Initialize anomaly detector.
        
        Args:
            threshold_pid_accesses: Number of decoy accesses by same PID to flag
            threshold_network_delay: Seconds after decoy access to check for network activity
        """
        self.threshold_pid_accesses = threshold_pid_accesses
        self.threshold_network_delay = threshold_network_delay
        self.pid_access_counts: Dict[int, int] = defaultdict(int)
        self.pid_access_times: Dict[int, List[float]] = defaultdict(list)
        self.decoy_access_times: Dict[str, float] = {}
    
    def analyze_event(self, event_data: Dict[str, Any]) -> List[str]:
        """Analyze event for anomalies.
        
        Args:
            event_data: Event data dictionary
            
        Returns:
            List of anomaly flag strings
        """
        flags = []
        pid = event_data.get("process_pid")
        decoy_id = event_data.get("decoy_id")
        event_type = event_data.get("event_type")
        timestamp = event_data.get("timestamp")
        
        # Convert timestamp to float for comparison
        try:
            event_time = datetime.fromisoformat(timestamp.replace("Z", "+00:00")).timestamp()
        except Exception:
            event_time = time.time()
        
        # Check for multiple accesses by same PID
        if pid:
            self.pid_access_counts[pid] += 1
            self.pid_access_times[pid].append(event_time)
            
            if self.pid_access_counts[pid] >= self.threshold_pid_accesses:
                flags.append(f"multiple_accesses_same_pid_{pid}")
        
        # Track decoy access times for network correlation
        if event_type in ["opened", "read", "modified"]:
            self.decoy_access_times[decoy_id] = event_time
        
        # Check for rapid sequential accesses
        if pid and len(self.pid_access_times[pid]) > 1:
            recent_times = [t for t in self.pid_access_times[pid] if event_time - t < 60]
            if len(recent_times) >= 3:
                flags.append(f"rapid_sequential_accesses_pid_{pid}")
        
        return flags
    
    def check_network_correlation(self, decoy_id: str) -> bool:
        """Check if network activity occurred shortly after decoy access.
        
        Args:
            decoy_id: Decoy ID to check
            
        Returns:
            True if network activity detected within threshold
        """
        if decoy_id not in self.decoy_access_times:
            return False
        
        access_time = self.decoy_access_times[decoy_id]
        current_time = time.time()
        
        # Check if within threshold window
        if current_time - access_time <= self.threshold_network_delay:
            # In a real implementation, this would check for actual network connections
            # For now, we'll return False as this requires additional monitoring
            return False
        
        return False
    
    def reset(self) -> None:
        """Reset detector state."""
        self.pid_access_counts.clear()
        self.pid_access_times.clear()
        self.decoy_access_times.clear()

