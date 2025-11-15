#!/usr/bin/env python3
"""Export honeypot events to STIX2 format."""

import sys
import os
import json
import argparse
from datetime import datetime
from uuid import uuid4

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from decoy_honeypot.storage import EncryptedStorage


def create_stix2_bundle(events: list) -> dict:
    """Create STIX2 bundle from events.
    
    Args:
        events: List of event dictionaries
        
    Returns:
        STIX2 bundle dictionary
    """
    objects = []
    
    for event in events:
        # Create File object for decoy
        file_id = f"file--{uuid4()}"
        file_obj = {
            "type": "file",
            "id": file_id,
            "name": os.path.basename(event.get("decoy_path", "")),
            "hashes": {}
        }
        
        if event.get("file_hash_after"):
            file_obj["hashes"]["SHA-256"] = event["file_hash_after"]
        elif event.get("file_hash_before"):
            file_obj["hashes"]["SHA-256"] = event["file_hash_before"]
        
        objects.append(file_obj)
        
        # Create Process object if available
        process_id = None
        if event.get("process_name"):
            process_id = f"process--{uuid4()}"
            process_obj = {
                "type": "process",
                "id": process_id,
                "name": event["process_name"],
                "pid": event.get("process_pid"),
                "command_line": event.get("process_cmdline"),
            }
            objects.append(process_obj)
        
        # Create User-Account object
        user_id = f"user-account--{uuid4()}"
        user_obj = {
            "type": "user-account",
            "id": user_id,
            "user_id": event.get("user_account", "unknown"),
        }
        objects.append(user_obj)
        
        # Create Observed Data
        observed_id = f"observed-data--{uuid4()}"
        observed_obj = {
            "type": "observed-data",
            "id": observed_id,
            "first_observed": event.get("timestamp"),
            "last_observed": event.get("timestamp"),
            "number_observed": 1,
            "objects": {
                "0": {
                    "type": "file",
                    "name": os.path.basename(event.get("decoy_path", "")),
                    "hashes": file_obj.get("hashes", {})
                }
            }
        }
        
        if process_id:
            observed_obj["objects"]["1"] = {
                "type": "process",
                "name": event["process_name"],
                "pid": event.get("process_pid"),
            }
        
        objects.append(observed_obj)
        
        # Create Indicator for decoy access
        indicator_id = f"indicator--{uuid4()}"
        indicator_obj = {
            "type": "indicator",
            "id": indicator_id,
            "labels": ["malicious-activity"],
            "pattern": f"[file:name = '{os.path.basename(event.get('decoy_path', ''))}']",
            "pattern_type": "stix",
            "valid_from": event.get("timestamp"),
            "description": f"Decoy file access detected: {event.get('event_type')}",
        }
        objects.append(indicator_obj)
        
        # Create Sighting
        sighting_id = f"sighting--{uuid4()}"
        sighting_obj = {
            "type": "sighting",
            "id": sighting_id,
            "first_seen": event.get("timestamp"),
            "last_seen": event.get("timestamp"),
            "count": 1,
            "sighting_of_ref": indicator_id,
            "where_sighted_refs": [observed_id],
        }
        objects.append(sighting_obj)
    
    # Create bundle
    bundle = {
        "type": "bundle",
        "id": f"bundle--{uuid4()}",
        "spec_version": "2.1",
        "objects": objects
    }
    
    return bundle


def export_to_stix2(storage: EncryptedStorage, output_path: str, limit: int = None) -> int:
    """Export events to STIX2 format.
    
    Args:
        storage: EncryptedStorage instance
        output_path: Path to output STIX2 JSON file
        limit: Maximum number of events to export
        
    Returns:
        Number of events exported
    """
    # Get events
    events = storage.get_recent_events(limit=limit if limit else 10000)
    
    if not events:
        print("No events to export")
        return 0
    
    # Create STIX2 bundle
    bundle = create_stix2_bundle(events)
    
    # Write STIX2 JSON
    with open(output_path, "w", encoding="utf-8") as f:
        json.dump(bundle, f, indent=2)
    
    return len(events)


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(description="Export honeypot events to STIX2 format")
    parser.add_argument("--input", required=True, help="Path to database file")
    parser.add_argument("--output", required=True, help="Path to output STIX2 JSON file")
    parser.add_argument("--key", help="Path to encryption key file (default: .decoy_key)")
    parser.add_argument("--limit", type=int, help="Maximum number of events to export")
    
    args = parser.parse_args()
    
    key_path = args.key or ".decoy_key"
    
    # Initialize storage
    storage = EncryptedStorage(args.input, key_path)
    
    # Export to STIX2
    count = export_to_stix2(storage, args.output, args.limit)
    print(f"Exported {count} events to {args.output}")


if __name__ == "__main__":
    main()

