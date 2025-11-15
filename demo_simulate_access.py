#!/usr/bin/env python3
"""Demo script to simulate access to a decoy file for testing."""

import os
import sys
import time
import argparse
from pathlib import Path


def simulate_access(file_path: str, operation: str = "read") -> None:
    """Simulate access to a decoy file.
    
    Args:
        file_path: Path to decoy file
        operation: Type of operation (read, write, delete, rename)
    """
    if not os.path.exists(file_path):
        print(f"Error: File not found: {file_path}")
        sys.exit(1)
    
    print(f"Simulating {operation} operation on: {file_path}")
    
    if operation == "read":
        # Read the file
        with open(file_path, "r") as f:
            content = f.read()
        print(f"Read {len(content)} bytes from file")
    
    elif operation == "write":
        # Append to the file
        with open(file_path, "a") as f:
            f.write("\n# Modified by test script\n")
        print("Appended content to file")
    
    elif operation == "delete":
        # Delete the file
        os.remove(file_path)
        print("Deleted file")
    
    elif operation == "rename":
        # Rename the file
        new_path = file_path + ".backup"
        os.rename(file_path, new_path)
        print(f"Renamed file to: {new_path}")
    
    else:
        print(f"Unknown operation: {operation}")
        sys.exit(1)
    
    print("Operation completed. Check the honeypot logs for the event.")


def main():
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Simulate access to a decoy file for testing"
    )
    parser.add_argument(
        "file_path",
        help="Path to decoy file"
    )
    parser.add_argument(
        "--operation",
        choices=["read", "write", "delete", "rename"],
        default="read",
        help="Type of operation to simulate (default: read)"
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0,
        help="Delay in seconds before operation (default: 0)"
    )
    
    args = parser.parse_args()
    
    if args.delay > 0:
        print(f"Waiting {args.delay} seconds...")
        time.sleep(args.delay)
    
    simulate_access(args.file_path, args.operation)


if __name__ == "__main__":
    main()

