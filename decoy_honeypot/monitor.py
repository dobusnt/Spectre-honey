"""File system monitoring for decoy files."""

import os
import time
import threading
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, Set
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler, FileSystemEvent
import logging

from decoy_honeypot.storage import EncryptedStorage
from decoy_honeypot.forensics import (
    get_hostname, get_host_ips, get_user_account,
    get_process_info, calculate_file_hash
)
from decoy_honeypot.alert import AlertManager
from decoy_honeypot.anomaly import AnomalyDetector
from decoy_honeypot.config import Config


logger = logging.getLogger(__name__)


class DecoyEventHandler(FileSystemEventHandler):
    """Event handler for decoy file system events."""
    
    def __init__(self, storage: EncryptedStorage, alert_manager: AlertManager,
                 anomaly_detector: Optional[AnomalyDetector], config: Config):
        """Initialize event handler.
        
        Args:
            storage: EncryptedStorage instance
            alert_manager: AlertManager instance
            anomaly_detector: Optional AnomalyDetector instance
            config: Config instance
        """
        self.storage = storage
        self.alert_manager = alert_manager
        self.anomaly_detector = anomaly_detector
        self.config = config
        self.tracked_decoys: Set[str] = set()
        self._load_tracked_decoys()
    
    def _load_tracked_decoys(self) -> None:
        """Load list of tracked decoy paths from database."""
        # This would query the database for all registered decoys
        # For now, we'll track them as events come in
        pass
    
    def _is_decoy(self, file_path: str) -> bool:
        """Check if a file path is a tracked decoy.
        
        Args:
            file_path: Path to check
            
        Returns:
            True if file is a tracked decoy
        """
        # Check if already tracked
        if file_path in self.tracked_decoys:
            return True
        
        # Check database
        decoy_info = self.storage.get_decoy_by_path(file_path)
        if decoy_info:
            self.tracked_decoys.add(file_path)
            return True
        
        return False
    
    def _get_decoy_id(self, file_path: str) -> Optional[str]:
        """Get decoy ID for a file path.
        
        Args:
            file_path: Path to decoy file
            
        Returns:
            Decoy ID or None
        """
        decoy_info = self.storage.get_decoy_by_path(file_path)
        if decoy_info:
            return decoy_info["id"]
        return None
    
    def _handle_event(self, event: FileSystemEvent, event_type: str) -> None:
        """Handle a file system event.
        
        Args:
            event: FileSystemEvent instance
            event_type: Type of event (opened, modified, deleted, etc.)
        """
        # Only process file events, not directory events
        if event.is_directory:
            return
        
        # For moved events, check both source and destination
        file_path = os.path.abspath(event.src_path)
        if hasattr(event, "dest_path") and event_type == "moved":
            # Check if destination is a decoy
            dest_path = os.path.abspath(event.dest_path)
            if self._is_decoy(dest_path):
                file_path = dest_path
            elif not self._is_decoy(file_path):
                # Neither source nor destination is a decoy
                return
        else:
            # For other events, check if source is a decoy
            if not self._is_decoy(file_path):
                return
        
        decoy_id = self._get_decoy_id(file_path)
        if not decoy_id:
            return
        
        # Get forensic data
        hostname = get_hostname()
        host_ips = get_host_ips()
        user_account = get_user_account()
        
        # Try to get process information
        # Note: On some systems, getting the process that triggered the event
        # may require elevated privileges or may not be directly available
        process_info = {}
        try:
            # This is a limitation - watchdog doesn't directly provide PID
            # We could use platform-specific methods, but for cross-platform
            # we'll leave it as None and note this in documentation
            process_info = get_process_info(None)
        except Exception as e:
            logger.warning(f"Could not get process info: {e}")
        
        # Get file hashes
        file_hash_before = None
        file_hash_after = None
        
        if event_type in ["modified", "moved", "deleted"]:
            # For modification events, we'd ideally capture hash before
            # but watchdog doesn't provide that, so we capture after
            if os.path.exists(file_path):
                file_hash_after = calculate_file_hash(file_path)
        
        if event_type in ["opened", "read", "modified"]:
            if os.path.exists(file_path):
                file_hash_after = calculate_file_hash(file_path)
        
        # Handle source path for move/copy events
        source_path = None
        if hasattr(event, "dest_path") and event_type == "moved":
            # For move events, src_path is the original location, dest_path is the new location
            # If we're tracking the destination decoy, record source as source_path
            if file_path == os.path.abspath(event.dest_path):
                source_path = os.path.abspath(event.src_path)
            # If we're tracking the source decoy, record destination as source_path
            elif file_path == os.path.abspath(event.src_path):
                source_path = os.path.abspath(event.dest_path)
        
        # Build event data
        event_data = {
            "timestamp": datetime.utcnow().isoformat() + "Z",
            "event_type": event_type,
            "decoy_path": file_path,
            "decoy_id": decoy_id,
            "process_name": process_info.get("process_name"),
            "process_pid": process_info.get("process_pid"),
            "process_cmdline": process_info.get("process_cmdline"),
            "user_account": user_account,
            "source_path": source_path,
            "hostname": hostname,
            "host_ips": host_ips,
            "file_hash_before": file_hash_before,
            "file_hash_after": file_hash_after,
            "metadata": {},
            "anomaly_flags": [],
        }
        
        # Run anomaly detection if enabled
        if self.anomaly_detector:
            anomaly_flags = self.anomaly_detector.analyze_event(event_data)
            event_data["anomaly_flags"] = anomaly_flags
        
        # Record event in database
        try:
            event_id = self.storage.record_event(event_data)
            logger.info(f"Recorded event {event_id}: {event_type} on {file_path}")
        except Exception as e:
            logger.error(f"Failed to record event: {e}")
            return
        
        # Send alerts
        try:
            alert_results = self.alert_manager.send_alert(event_data)
            logger.info(f"Alert results: {alert_results}")
        except Exception as e:
            logger.error(f"Failed to send alerts: {e}")
    
    def on_created(self, event: FileSystemEvent) -> None:
        """Handle file creation event."""
        self._handle_event(event, "created")
    
    def on_modified(self, event: FileSystemEvent) -> None:
        """Handle file modification event."""
        self._handle_event(event, "modified")
    
    def on_deleted(self, event: FileSystemEvent) -> None:
        """Handle file deletion event."""
        self._handle_event(event, "deleted")
    
    def on_moved(self, event: FileSystemEvent) -> None:
        """Handle file move/rename event."""
        self._handle_event(event, "moved")
    
    def on_opened(self, event: FileSystemEvent) -> None:
        """Handle file open event (if supported by platform)."""
        self._handle_event(event, "opened")
    
    def on_closed(self, event: FileSystemEvent) -> None:
        """Handle file close event (if supported by platform)."""
        self._handle_event(event, "closed")


class DecoyMonitor:
    """Main monitor class for watching decoy files."""
    
    def __init__(self, config: Config, storage: EncryptedStorage,
                 alert_manager: AlertManager, anomaly_detector: Optional[AnomalyDetector] = None):
        """Initialize monitor.
        
        Args:
            config: Config instance
            storage: EncryptedStorage instance
            alert_manager: AlertManager instance
            anomaly_detector: Optional AnomalyDetector instance
        """
        self.config = config
        self.storage = storage
        self.alert_manager = alert_manager
        self.anomaly_detector = anomaly_detector
        self.observer: Optional[Observer] = None
        self.running = False
        self._lock = threading.Lock()
    
    def start(self) -> None:
        """Start monitoring decoy files."""
        with self._lock:
            if self.running:
                logger.warning("Monitor is already running")
                return
            
            self.observer = Observer()
            event_handler = DecoyEventHandler(
                self.storage,
                self.alert_manager,
                self.anomaly_detector,
                self.config
            )
            
            # Watch all target directories
            for target_dir in self.config.target_directories:
                abs_dir = os.path.abspath(target_dir)
                if not os.path.exists(abs_dir):
                    logger.warning(f"Target directory does not exist: {abs_dir}")
                    continue
                
                self.observer.schedule(event_handler, abs_dir, recursive=True)
                logger.info(f"Watching directory: {abs_dir}")
            
            self.observer.start()
            self.running = True
            logger.info("Monitor started")
    
    def stop(self) -> None:
        """Stop monitoring."""
        with self._lock:
            if not self.running:
                return
            
            if self.observer:
                self.observer.stop()
                self.observer.join(timeout=5)
                self.observer = None
            
            self.running = False
            logger.info("Monitor stopped")
    
    def is_running(self) -> bool:
        """Check if monitor is running.
        
        Returns:
            True if running
        """
        return self.running

