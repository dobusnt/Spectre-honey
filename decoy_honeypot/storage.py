"""Encrypted SQLite storage for honeypot events."""

import os
import sqlite3
import json
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Dict, Any, Optional, List
from cryptography.fernet import Fernet


class EncryptedStorage:
    """Encrypted SQLite database wrapper for storing honeypot events."""
    
    def __init__(self, db_path: str, encryption_key_path: str):
        """Initialize encrypted storage.
        
        Args:
            db_path: Path to SQLite database file
            encryption_key_path: Path to encryption key file
        """
        self.db_path = db_path
        self.encryption_key_path = encryption_key_path
        self._fernet: Optional[Fernet] = None
        self._init_database()
    
    def _get_or_create_key(self) -> bytes:
        """Get existing encryption key or create a new one."""
        if os.path.exists(self.encryption_key_path):
            with open(self.encryption_key_path, "rb") as f:
                key = f.read()
        else:
            # Generate a new key
            key = Fernet.generate_key()
            # Store it securely
            os.makedirs(os.path.dirname(self.encryption_key_path) or ".", exist_ok=True)
            with open(self.encryption_key_path, "wb") as f:
                f.write(key)
            # Set restrictive permissions (Unix-like)
            try:
                os.chmod(self.encryption_key_path, 0o600)
            except (OSError, AttributeError):
                pass  # Windows doesn't support chmod the same way
        return key
    
    def _get_fernet(self) -> Fernet:
        """Get Fernet cipher instance."""
        if self._fernet is None:
            key = self._get_or_create_key()
            self._fernet = Fernet(key)
        return self._fernet
    
    def _encrypt_value(self, value: str) -> bytes:
        """Encrypt a string value."""
        return self._get_fernet().encrypt(value.encode())
    
    def _decrypt_value(self, encrypted: bytes) -> str:
        """Decrypt a bytes value to string."""
        return self._get_fernet().decrypt(encrypted).decode()
    
    def _init_database(self) -> None:
        """Initialize the database schema."""
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Create events table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                event_type TEXT NOT NULL,
                decoy_path TEXT NOT NULL,
                decoy_id TEXT NOT NULL,
                process_name TEXT,
                process_pid INTEGER,
                process_cmdline TEXT,
                user_account TEXT,
                source_path TEXT,
                hostname TEXT,
                host_ips TEXT,
                file_hash_before TEXT,
                file_hash_after TEXT,
                metadata TEXT,
                anomaly_flags TEXT
            )
        """)
        
        # Create decoys table to track registered decoys
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS decoys (
                id TEXT PRIMARY KEY,
                path TEXT NOT NULL UNIQUE,
                template_name TEXT,
                created_at TEXT NOT NULL,
                initial_hash TEXT NOT NULL
            )
        """)
        
        # Create indexes for faster queries
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_decoy_id ON events(decoy_id)
        """)
        cursor.execute("""
            CREATE INDEX IF NOT EXISTS idx_events_process_pid ON events(process_pid)
        """)
        
        conn.commit()
        conn.close()
    
    def register_decoy(self, decoy_id: str, path: str, template_name: str, initial_hash: str) -> None:
        """Register a new decoy file.
        
        Args:
            decoy_id: Unique identifier for the decoy
            path: Full path to the decoy file
            template_name: Name of the template used
            initial_hash: SHA-256 hash of the file
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            INSERT OR REPLACE INTO decoys (id, path, template_name, created_at, initial_hash)
            VALUES (?, ?, ?, ?, ?)
        """, (decoy_id, path, template_name, datetime.utcnow().isoformat(), initial_hash))
        
        conn.commit()
        conn.close()
    
    def get_decoy_by_path(self, path: str) -> Optional[Dict[str, Any]]:
        """Get decoy information by file path.
        
        Args:
            path: Full path to the decoy file
            
        Returns:
            Decoy information dict or None if not found
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("SELECT id, path, template_name, created_at, initial_hash FROM decoys WHERE path = ?", (path,))
        row = cursor.fetchone()
        conn.close()
        
        if row:
            return {
                "id": row[0],
                "path": row[1],
                "template_name": row[2],
                "created_at": row[3],
                "initial_hash": row[4],
            }
        return None
    
    def record_event(self, event_data: Dict[str, Any]) -> int:
        """Record a honeypot event.
        
        Args:
            event_data: Dictionary containing event information
            
        Returns:
            Event ID
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Serialize metadata and anomaly flags
        metadata_json = json.dumps(event_data.get("metadata", {}))
        anomaly_flags_json = json.dumps(event_data.get("anomaly_flags", []))
        
        cursor.execute("""
            INSERT INTO events (
                timestamp, event_type, decoy_path, decoy_id,
                process_name, process_pid, process_cmdline,
                user_account, source_path, hostname, host_ips,
                file_hash_before, file_hash_after, metadata, anomaly_flags
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event_data.get("timestamp"),
            event_data.get("event_type"),
            event_data.get("decoy_path"),
            event_data.get("decoy_id"),
            event_data.get("process_name"),
            event_data.get("process_pid"),
            event_data.get("process_cmdline"),
            event_data.get("user_account"),
            event_data.get("source_path"),
            event_data.get("hostname"),
            json.dumps(event_data.get("host_ips", [])),
            event_data.get("file_hash_before"),
            event_data.get("file_hash_after"),
            metadata_json,
            anomaly_flags_json,
        ))
        
        event_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return event_id
    
    def get_recent_events(self, limit: int = 100, offset: int = 0) -> List[Dict[str, Any]]:
        """Get recent events.
        
        Args:
            limit: Maximum number of events to return
            offset: Offset for pagination
            
        Returns:
            List of event dictionaries
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        cursor.execute("""
            SELECT 
                id, timestamp, event_type, decoy_path, decoy_id,
                process_name, process_pid, process_cmdline,
                user_account, source_path, hostname, host_ips,
                file_hash_before, file_hash_after, metadata, anomaly_flags
            FROM events
            ORDER BY timestamp DESC
            LIMIT ? OFFSET ?
        """, (limit, offset))
        
        rows = cursor.fetchall()
        conn.close()
        
        events = []
        for row in rows:
            events.append({
                "id": row[0],
                "timestamp": row[1],
                "event_type": row[2],
                "decoy_path": row[3],
                "decoy_id": row[4],
                "process_name": row[5],
                "process_pid": row[6],
                "process_cmdline": row[7],
                "user_account": row[8],
                "source_path": row[9],
                "hostname": row[10],
                "host_ips": json.loads(row[11]) if row[11] else [],
                "file_hash_before": row[12],
                "file_hash_after": row[13],
                "metadata": json.loads(row[14]) if row[14] else {},
                "anomaly_flags": json.loads(row[15]) if row[15] else [],
            })
        
        return events
    
    def export_events_json(self, output_path: str, limit: Optional[int] = None) -> int:
        """Export events to JSON file.
        
        Args:
            output_path: Path to output JSON file
            limit: Maximum number of events to export (None for all)
            
        Returns:
            Number of events exported
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        if limit:
            cursor.execute("""
                SELECT 
                    id, timestamp, event_type, decoy_path, decoy_id,
                    process_name, process_pid, process_cmdline,
                    user_account, source_path, hostname, host_ips,
                    file_hash_before, file_hash_after, metadata, anomaly_flags
                FROM events
                ORDER BY timestamp DESC
                LIMIT ?
            """, (limit,))
        else:
            cursor.execute("""
                SELECT 
                    id, timestamp, event_type, decoy_path, decoy_id,
                    process_name, process_pid, process_cmdline,
                    user_account, source_path, hostname, host_ips,
                    file_hash_before, file_hash_after, metadata, anomaly_flags
                FROM events
                ORDER BY timestamp DESC
            """)
        
        rows = cursor.fetchall()
        conn.close()
        
        events = []
        for row in rows:
            events.append({
                "id": row[0],
                "timestamp": row[1],
                "event_type": row[2],
                "decoy_path": row[3],
                "decoy_id": row[4],
                "process_name": row[5],
                "process_pid": row[6],
                "process_cmdline": row[7],
                "user_account": row[8],
                "source_path": row[9],
                "hostname": row[10],
                "host_ips": json.loads(row[11]) if row[11] else [],
                "file_hash_before": row[12],
                "file_hash_after": row[13],
                "metadata": json.loads(row[14]) if row[14] else {},
                "anomaly_flags": json.loads(row[15]) if row[15] else [],
            })
        
        with open(output_path, "w") as f:
            json.dump(events, f, indent=2)
        
        return len(events)
    
    def get_statistics(self) -> Dict[str, Any]:
        """Get database statistics.
        
        Returns:
            Dictionary with statistics
        """
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        
        # Total events
        cursor.execute("SELECT COUNT(*) FROM events")
        total_events = cursor.fetchone()[0]
        
        # Events by type
        cursor.execute("SELECT event_type, COUNT(*) FROM events GROUP BY event_type")
        events_by_type = dict(cursor.fetchall())
        
        # Total decoys
        cursor.execute("SELECT COUNT(*) FROM decoys")
        total_decoys = cursor.fetchone()[0]
        
        # Recent events (last 24 hours)
        cursor.execute("""
            SELECT COUNT(*) FROM events 
            WHERE timestamp >= datetime('now', '-1 day')
        """)
        recent_events = cursor.fetchone()[0]
        
        conn.close()
        
        return {
            "total_events": total_events,
            "events_by_type": events_by_type,
            "total_decoys": total_decoys,
            "recent_events_24h": recent_events,
        }

