"""Forensic data collection utilities."""

import os
import socket
import platform
import getpass
from typing import Dict, Any, List, Optional
import psutil


def get_hostname() -> str:
    """Get system hostname.
    
    Returns:
        Hostname string
    """
    try:
        return socket.gethostname()
    except Exception:
        return platform.node() or "unknown"


def get_host_ips() -> List[str]:
    """Get all IP addresses of the host.
    
    Returns:
        List of IP address strings
    """
    ips = []
    try:
        # Get all network interfaces
        for interface, addrs in psutil.net_if_addrs().items():
            for addr in addrs:
                if addr.family == socket.AF_INET:  # IPv4
                    ip = addr.address
                    if ip and ip != "127.0.0.1":
                        ips.append(ip)
                elif addr.family == socket.AF_INET6:  # IPv6
                    ip = addr.address
                    if ip and ip != "::1":
                        ips.append(ip)
    except Exception:
        pass
    
    # Fallback to socket method
    if not ips:
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ips.append(s.getsockname()[0])
            s.close()
        except Exception:
            pass
    
    return ips


def get_user_account() -> str:
    """Get current user account name.
    
    Returns:
        Username string
    """
    try:
        return getpass.getuser()
    except Exception:
        return os.getenv("USER", os.getenv("USERNAME", "unknown"))


def get_process_info(pid: Optional[int]) -> Dict[str, Any]:
    """Get process information by PID.
    
    Args:
        pid: Process ID (None if unavailable)
        
    Returns:
        Dictionary with process_name, process_pid, process_cmdline
    """
    if pid is None:
        return {
            "process_name": None,
            "process_pid": None,
            "process_cmdline": None,
        }
    
    try:
        process = psutil.Process(pid)
        process_name = process.name()
        
        # Get command line (may require elevated privileges on some systems)
        try:
            cmdline = " ".join(process.cmdline())
        except (psutil.AccessDenied, psutil.NoSuchProcess):
            cmdline = None
        
        return {
            "process_name": process_name,
            "process_pid": pid,
            "process_cmdline": cmdline,
        }
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
        return {
            "process_name": None,
            "process_pid": pid,
            "process_cmdline": None,
        }


def calculate_file_hash(file_path: str) -> Optional[str]:
    """Calculate SHA-256 hash of a file.
    
    Args:
        file_path: Path to file
        
    Returns:
        SHA-256 hash as hex string, or None if file doesn't exist
    """
    if not os.path.exists(file_path):
        return None
    
    try:
        import hashlib
        sha256 = hashlib.sha256()
        with open(file_path, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return None

