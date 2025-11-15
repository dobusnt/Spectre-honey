"""Command-line interface for decoy honeypot."""

import os
import sys
import argparse
import signal
import json
import logging
from pathlib import Path
from typing import Optional

from decoy_honeypot.config import Config
from decoy_honeypot.storage import EncryptedStorage
from decoy_honeypot.seed import DecoySeeder
from decoy_honeypot.monitor import DecoyMonitor
from decoy_honeypot.alert import AlertManager
from decoy_honeypot.anomaly import AnomalyDetector


# Global monitor instance for signal handling
_monitor_instance: Optional[DecoyMonitor] = None


def setup_logging(level: str = "INFO") -> None:
    """Setup structured logging.
    
    Args:
        level: Logging level
    """
    log_level = getattr(logging, level.upper(), logging.INFO)
    
    # JSON formatter for structured logging
    class JSONFormatter(logging.Formatter):
        def format(self, record):
            log_data = {
                "timestamp": self.formatTime(record, self.datefmt),
                "level": record.levelname,
                "logger": record.name,
                "message": record.getMessage(),
            }
            if record.exc_info:
                log_data["exception"] = self.formatException(record.exc_info)
            return json.dumps(log_data)
    
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JSONFormatter())
    
    logger = logging.getLogger()
    logger.setLevel(log_level)
    logger.addHandler(handler)


def cmd_init(args: argparse.Namespace) -> int:
    """Initialize configuration and encryption keys.
    
    Args:
        args: Command-line arguments
        
    Returns:
        Exit code
    """
    config_path = args.config
    
    if os.path.exists(config_path):
        if not args.force:
            print(f"Config file already exists: {config_path}")
            print("Use --force to overwrite")
            return 1
    
    # Create default config
    config = Config()
    config.to_file(config_path)
    
    # Initialize storage to create encryption key
    storage = EncryptedStorage(config.db_path, config.encryption_key_path)
    
    print(f"Initialized configuration: {config_path}")
    print(f"Database: {config.db_path}")
    print(f"Encryption key: {config.encryption_key_path}")
    print("\nNext steps:")
    print("  1. Edit the config file to customize settings")
    print("  2. Run 'seed' to create decoy files")
    print("  3. Run 'start' to begin monitoring")
    
    return 0


def cmd_seed(args: argparse.Namespace) -> int:
    """Seed decoy files.
    
    Args:
        args: Command-line arguments
        
    Returns:
        Exit code
    """
    config_path = args.config
    if not os.path.exists(config_path):
        print(f"Config file not found: {config_path}")
        print("Run 'init' first to create configuration")
        return 1
    
    config = Config.from_file(config_path)
    
    # Initialize storage
    storage = EncryptedStorage(config.db_path, config.encryption_key_path)
    
    # Initialize seeder
    try:
        seeder = DecoySeeder(config.decoy_templates_path, storage)
    except FileNotFoundError as e:
        print(f"Error: {e}")
        print(f"Please create a templates file at: {config.decoy_templates_path}")
        return 1
    
    # Seed decoys
    count = args.count
    target_dirs = args.directories or config.target_directories
    template_filter = args.template
    
    try:
        results = seeder.seed_multiple(count, target_dirs, template_filter)
        
        print(f"Successfully seeded {len(results)} decoy files:")
        for decoy in results:
            print(f"  - {decoy['path']} (ID: {decoy['id'][:8]}...)")
        
        return 0
    except Exception as e:
        print(f"Error seeding decoys: {e}")
        return 1


def cmd_start(args: argparse.Namespace) -> int:
    """Start monitoring.
    
    Args:
        args: Command-line arguments
        
    Returns:
        Exit code
    """
    global _monitor_instance
    
    config_path = args.config
    if not os.path.exists(config_path):
        print(f"Config file not found: {config_path}")
        return 1
    
    config = Config.from_file(config_path)
    
    # Setup logging
    setup_logging(args.log_level)
    logger = logging.getLogger(__name__)
    
    # Initialize components
    storage = EncryptedStorage(config.db_path, config.encryption_key_path)
    alert_manager = AlertManager(config.alerts)
    
    anomaly_detector = None
    if config.anomaly_detection_enabled:
        anomaly_detector = AnomalyDetector(
            threshold_pid_accesses=config.anomaly_threshold_pid_accesses,
            threshold_network_delay=config.anomaly_threshold_network_delay
        )
    
    monitor = DecoyMonitor(config, storage, alert_manager, anomaly_detector)
    _monitor_instance = monitor
    
    # Setup signal handlers for graceful shutdown
    def signal_handler(sig, frame):
        logger.info("Received shutdown signal")
        monitor.stop()
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Start monitoring
    try:
        monitor.start()
        
        if config.webui.enabled:
            # Start web UI in a separate thread
            from decoy_honeypot.webui.app import create_app
            app = create_app(config, storage)
            
            def run_webui():
                app.run(
                    host=config.webui.host,
                    port=config.webui.port,
                    debug=False,
                    use_reloader=False
                )
            
            import threading
            webui_thread = threading.Thread(target=run_webui, daemon=True)
            webui_thread.start()
            logger.info(f"Web UI started at http://{config.webui.host}:{config.webui.port}")
        
        # Keep running
        logger.info("Monitoring started. Press Ctrl+C to stop.")
        while monitor.is_running():
            import time
            time.sleep(1)
        
        return 0
    except KeyboardInterrupt:
        logger.info("Shutting down...")
        monitor.stop()
        return 0
    except Exception as e:
        logger.error(f"Error during monitoring: {e}")
        monitor.stop()
        return 1


def cmd_stop(args: argparse.Namespace) -> int:
    """Stop monitoring (if running as daemon).
    
    Args:
        args: Command-line arguments
        
    Returns:
        Exit code
    """
    # This would typically interact with a PID file or service manager
    # For now, this is handled by signal in start command
    print("Use Ctrl+C in the start command to stop monitoring")
    return 0


def cmd_export(args: argparse.Namespace) -> int:
    """Export events to JSON.
    
    Args:
        args: Command-line arguments
        
    Returns:
        Exit code
    """
    config_path = args.config
    if not os.path.exists(config_path):
        print(f"Config file not found: {config_path}")
        return 1
    
    config = Config.from_file(config_path)
    storage = EncryptedStorage(config.db_path, config.encryption_key_path)
    
    output_path = args.output
    limit = args.limit
    
    try:
        count = storage.export_events_json(output_path, limit)
        print(f"Exported {count} events to {output_path}")
        return 0
    except Exception as e:
        print(f"Error exporting events: {e}")
        return 1


def cmd_status(args: argparse.Namespace) -> int:
    """Show status and statistics.
    
    Args:
        args: Command-line arguments
        
    Returns:
        Exit code
    """
    config_path = args.config
    if not os.path.exists(config_path):
        print(f"Config file not found: {config_path}")
        return 1
    
    config = Config.from_file(config_path)
    storage = EncryptedStorage(config.db_path, config.encryption_key_path)
    
    try:
        stats = storage.get_statistics()
        
        print("Decoy Honeypot Status")
        print("=" * 50)
        print(f"Database: {config.db_path}")
        print(f"Total Decoys: {stats['total_decoys']}")
        print(f"Total Events: {stats['total_events']}")
        print(f"Events (24h): {stats['recent_events_24h']}")
        print("\nEvents by Type:")
        for event_type, count in stats['events_by_type'].items():
            print(f"  {event_type}: {count}")
        
        # Show recent events
        if args.recent:
            print("\nRecent Events:")
            events = storage.get_recent_events(limit=10)
            for event in events:
                print(f"  [{event['timestamp']}] {event['event_type']} - {event['decoy_path']}")
                if event['process_name']:
                    print(f"    Process: {event['process_name']} (PID: {event['process_pid']})")
        
        return 0
    except Exception as e:
        print(f"Error getting status: {e}")
        return 1


def main() -> int:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description="Advanced Decoy File Honeypot",
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        "--config",
        default="config.yml",
        help="Path to configuration file (default: config.yml)"
    )
    
    subparsers = parser.add_subparsers(dest="command", help="Commands")
    
    # Init command
    init_parser = subparsers.add_parser("init", help="Initialize configuration")
    init_parser.add_argument("--force", action="store_true", help="Overwrite existing config")
    
    # Seed command
    seed_parser = subparsers.add_parser("seed", help="Generate and place decoy files")
    seed_parser.add_argument("--count", type=int, default=10, help="Number of decoys to create")
    seed_parser.add_argument("--directories", nargs="+", help="Target directories (overrides config)")
    seed_parser.add_argument("--template", help="Filter by template name")
    
    # Start command
    start_parser = subparsers.add_parser("start", help="Start monitoring")
    start_parser.add_argument("--log-level", default="INFO", choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    
    # Stop command
    subparsers.add_parser("stop", help="Stop monitoring")
    
    # Export command
    export_parser = subparsers.add_parser("export", help="Export events to JSON")
    export_parser.add_argument("--output", required=True, help="Output JSON file path")
    export_parser.add_argument("--limit", type=int, help="Limit number of events")
    
    # Status command
    status_parser = subparsers.add_parser("status", help="Show status and statistics")
    status_parser.add_argument("--recent", action="store_true", help="Show recent events")
    
    args = parser.parse_args()
    
    if not args.command:
        parser.print_help()
        return 1
    
    # Route to command handler
    commands = {
        "init": cmd_init,
        "seed": cmd_seed,
        "start": cmd_start,
        "stop": cmd_stop,
        "export": cmd_export,
        "status": cmd_status,
    }
    
    handler = commands.get(args.command)
    if not handler:
        parser.print_help()
        return 1
    
    return handler(args)


if __name__ == "__main__":
    sys.exit(main())

