#!/usr/bin/env python3
"""Export honeypot events to CSV format."""

import sys
import os
import csv
import argparse
import sqlite3
import json

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from decoy_honeypot.storage import EncryptedStorage


def export_to_csv(storage: EncryptedStorage, output_path: str, limit: int = None) -> int:
    """Export events to CSV file.
    
    Args:
        storage: EncryptedStorage instance
        output_path: Path to output CSV file
        limit: Maximum number of events to export
        
    Returns:
        Number of events exported
    """
    # Get events
    events = storage.get_recent_events(limit=limit if limit else 10000)
    
    if not events:
        print("No events to export")
        return 0
    
    # Write CSV
    with open(output_path, "w", newline="", encoding="utf-8") as f:
        fieldnames = [
            "id", "timestamp", "event_type", "decoy_path", "decoy_id",
            "process_name", "process_pid", "process_cmdline",
            "user_account", "source_path", "hostname",
            "host_ips", "file_hash_before", "file_hash_after",
            "metadata", "anomaly_flags"
        ]
        
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        
        for event in events:
            row = {
                "id": event.get("id"),
                "timestamp": event.get("timestamp"),
                "event_type": event.get("event_type"),
                "decoy_path": event.get("decoy_path"),
                "decoy_id": event.get("decoy_id"),
                "process_name": event.get("process_name", ""),
                "process_pid": event.get("process_pid", ""),
                "process_cmdline": event.get("process_cmdline", ""),
                "user_account": event.get("user_account", ""),
                "source_path": event.get("source_path", ""),
                "hostname": event.get("hostname", ""),
                "host_ips": ", ".join(event.get("host_ips", [])),
                "file_hash_before": event.get("file_hash_before", ""),
                "file_hash_after": event.get("file_hash_after", ""),
                "metadata": json.dumps(event.get("metadata", {})),
                "anomaly_flags": ", ".join(event.get("anomaly_flags", [])),
            }
            writer.writerow(row)
    
    return len(events)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Export honeypot events to CSV")
    parser.add_argument("--input", required=True, help="Path to database file")
    parser.add_argument("--output", required=True, help="Path to output CSV file")
    parser.add_argument("--key", help="Path to encryption key file (default: .decoy_key)")
    parser.add_argument("--limit", type=int, help="Maximum number of events to export")
    
    args = parser.parse_args()
    
    key_path = args.key or ".decoy_key"
    
    # Initialize storage
    storage = EncryptedStorage(args.input, key_path)
    
    # Export to CSV
    count = export_to_csv(storage, args.output, args.limit)
    print(f"Exported {count} events to {args.output}")


if __name__ == "__main__":
    main()

