# Decoy File Honeypot

An advanced honeypot system for detecting unauthorized file access by creating realistic decoy files and monitoring them for any access attempts. When a decoy file is accessed, the system captures rich forensic metadata and can send alerts through multiple channels.

## Features

- **Cross-platform Support**: Works on Linux, Windows, and macOS
- **Realistic Decoy Files**: Template-based generation of documents, spreadsheets, code files, credentials, and database dumps
- **Comprehensive Monitoring**: Tracks file open/read, stat/metadata access, modify, rename, copy, and delete events
- **Forensic Metadata Capture**: Records timestamps, process information, user accounts, host details, and file hashes
- **Encrypted Storage**: SQLite database encrypted with AES-256 using Fernet
- **Multiple Alerting Backends**: HTTP webhook, SMTP email, and syslog support
- **Web Dashboard**: Flask-based dashboard for viewing recent events (optional)
- **Anomaly Detection**: Flags unusual access patterns (e.g., same PID accessing multiple decoys)
- **CLI Interface**: Easy-to-use command-line interface for all operations

## Installation

### Prerequisites

- Python 3.8 or higher
- pip

### Install from Source

```bash
# Clone or download the repository
cd SpectreHone

# Install the package
pip install -e .

# Or install with development dependencies
pip install -e ".[dev]"
```

### Docker

```bash
# Build the Docker image
docker build -t decoy-honeypot .

# Run the container
docker run -v $(pwd)/config.yml:/app/config.yml \
           -v $(pwd)/decoys:/app/decoys \
           -v $(pwd)/data:/app/data \
           decoy-honeypot
```

## Quick Start

### 1. Initialize Configuration

```bash
python cli.py init
```

This creates a `config.yml` file with default settings and generates an encryption key.

### 2. Customize Configuration

Edit `config.yml` to set:
- Target directories for decoy files
- Alerting backends (webhook, email, syslog)
- Web UI settings
- Anomaly detection thresholds

### 3. Seed Decoy Files

```bash
# Create 10 decoy files in configured directories
python cli.py seed --count 10

# Or specify custom directories
python cli.py seed --count 5 --directories /tmp/decoys ./test_decoys
```

### 4. Start Monitoring

```bash
python cli.py start
```

The monitor will watch all configured directories and log any access attempts to the encrypted database.

### 5. View Status

```bash
# Show statistics
python cli.py status

# Show statistics with recent events
python cli.py status --recent
```

### 6. Export Events

```bash
# Export all events to JSON
python cli.py export --output events.json

# Export last 100 events
python cli.py export --output recent_events.json --limit 100
```

## Configuration

The configuration file (`config.yml`) supports the following sections:

### Database

```yaml
database:
  path: decoy_honeypot.db
  encryption_key_path: .decoy_key
```

### Decoys

```yaml
decoys:
  target_directories:
    - ./decoys
    - /tmp/decoys
  templates_path: decoys.yml
```

### Monitoring

```yaml
monitoring:
  enabled: true
  interval: 1.0  # Check interval in seconds
```

### Alerts

#### Webhook

```yaml
alerts:
  webhook_url: "https://your-webhook-url.com/endpoint"
  webhook_enabled: true
```

#### Email

```yaml
alerts:
  email_smtp_server: "smtp.gmail.com"
  email_smtp_port: 587
  email_from: "alerts@yourdomain.com"
  email_to: "security@yourdomain.com"
  email_enabled: true
  email_username: "your-email@gmail.com"
  email_password: "your-app-password"
```

#### Syslog

```yaml
alerts:
  syslog_host: "syslog.example.com"
  syslog_port: 514
  syslog_enabled: true
```

### Web UI

```yaml
webui:
  enabled: true
  host: 127.0.0.1
  port: 5000
  auth_token: "your-strong-random-token-here"
```

Access the dashboard at `http://127.0.0.1:5000` and provide the auth token when prompted.

### Anomaly Detection

```yaml
anomaly_detection:
  enabled: true
  threshold_pid_accesses: 5  # Flag if same PID accesses this many decoys
  threshold_network_delay: 30  # Seconds to check for network activity after access
```

## Decoy Templates

Decoy templates are defined in `decoys.yml`. Each template includes:

- `name`: Template identifier
- `type`: Type of file (doc, spreadsheet, code, credentials, database)
- `content`: Template content with placeholders (e.g., `{{author}}`, `{{created}}`)
- `extension`: File extension
- `metadata`: Default metadata values

Example template:

```yaml
templates:
  - name: confidential_document
    type: doc
    content: |
      CONFIDENTIAL - INTERNAL USE ONLY
      Author: {{author}}
      Created: {{created}}
      ...
    extension: .docx.txt
    metadata:
      author: "John Smith"
      company: "Acme Corporation"
```

## Testing

### Run Tests

```bash
# Install test dependencies
pip install -e ".[dev]"

# Run all tests
pytest

# Run with coverage
pytest --cov=decoy_honeypot --cov-report=html
```

### Simulate Access

Use the demo script to simulate access to a decoy file:

```bash
# Read a decoy file
python demo_simulate_access.py ./decoys/confidential_document_abc123.txt --operation read

# Modify a decoy file
python demo_simulate_access.py ./decoys/confidential_document_abc123.txt --operation write

# Delete a decoy file
python demo_simulate_access.py ./decoys/confidential_document_abc123.txt --operation delete
```

## Security Considerations

### Encryption Key

- The encryption key (`.decoy_key`) is automatically generated on first run
- Store this key securely - without it, the database cannot be decrypted
- Set restrictive file permissions: `chmod 600 .decoy_key`
- Consider storing the key in a secure key management system for production

### File Permissions

- Ensure decoy files have appropriate permissions to be accessible by potential attackers
- On Linux/Unix, consider: `chmod 644 decoy_file.txt`
- The honeypot should run with minimal privileges (not as root)

### Database Security

- The SQLite database is encrypted at rest using AES-256
- Store the database file in a secure location
- Regularly backup the database and encryption key

### Process Information

- On some systems, reading process command lines may require elevated privileges
- The system will gracefully handle cases where process information is unavailable
- Consider running with appropriate permissions if detailed process information is critical

### Network Security

- If using the web UI, ensure it's only accessible on trusted networks
- Use strong authentication tokens
- Consider using HTTPS in production (requires reverse proxy)

### Legal and Ethical Considerations

- Only deploy honeypots on systems you own or have explicit permission to monitor
- Ensure compliance with local laws and regulations
- Clearly document the presence of honeypots in security policies
- Do not use honeypots to entrap or harm legitimate users

## Deployment

### Production Deployment

1. **Install Dependencies**
   ```bash
   pip install -e .
   ```

2. **Initialize Configuration**
   ```bash
   python cli.py init
   ```

3. **Customize Configuration**
   - Edit `config.yml` with production settings
   - Set strong authentication tokens
   - Configure alerting backends

4. **Seed Decoy Files**
   ```bash
   python cli.py seed --count 20
   ```

5. **Run as Service**

   **Linux (systemd):**
   ```ini
   [Unit]
   Description=Decoy Honeypot
   After=network.target

   [Service]
   Type=simple
   User=honeypot
   WorkingDirectory=/opt/decoy-honeypot
   ExecStart=/usr/bin/python3 /opt/decoy-honeypot/cli.py start --config /opt/decoy-honeypot/config.yml
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```

   **Windows (NSSM):**
   ```bash
   nssm install DecoyHoneypot "C:\Python\python.exe" "C:\path\to\cli.py" start --config "C:\path\to\config.yml"
   ```

### Docker Deployment

```bash
# Build image
docker build -t decoy-honeypot .

# Run container
docker run -d \
  --name decoy-honeypot \
  -v $(pwd)/config.yml:/app/config.yml:ro \
  -v $(pwd)/decoys:/app/decoys \
  -v $(pwd)/data:/app/data \
  --restart unless-stopped \
  decoy-honeypot
```

## Data Export

### JSON Export

```bash
python cli.py export --output events.json
```

### CSV Export

Use the provided export script:

```bash
python scripts/export_to_csv.py --input decoy_honeypot.db --output events.csv
```

### STIX2 Export

Convert events to STIX2 format for integration with SOC tools:

```bash
python scripts/export_to_stix2.py --input decoy_honeypot.db --output events.stix2.json
```

## Troubleshooting

### Monitor Not Starting

- Check that target directories exist
- Verify file permissions on target directories
- Check logs for error messages

### Events Not Being Recorded

- Ensure decoy files are registered in the database (check with `status` command)
- Verify file system events are being generated (test with `demo_simulate_access.py`)
- Check database file permissions

### Alerts Not Sending

- Verify alert configuration in `config.yml`
- Test webhook URL manually with curl
- Check SMTP credentials and firewall rules
- Verify syslog server is reachable

### Process Information Missing

- On some systems, reading process details requires elevated privileges
- This is expected behavior and the system will continue to function
- Consider running with appropriate permissions if process details are critical

## Architecture

```
decoy_honeypot/
├── __init__.py
├── config.py          # Configuration management
├── storage.py         # Encrypted SQLite storage
├── seed.py            # Decoy file generation
├── monitor.py         # File system monitoring
├── forensics.py       # Forensic data collection
├── alert.py           # Alerting backends
├── anomaly.py         # Anomaly detection
├── cli.py             # Command-line interface
└── webui/             # Flask web dashboard
    ├── __init__.py
    ├── app.py
    └── templates/
        └── dashboard.html
```

## Contributing

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass
6. Submit a pull request

## License

MIT License - see [[LICENSE]] file for details

## Disclaimer

This tool is provided for security research and defensive purposes only. Users are responsible for ensuring compliance with all applicable laws and regulations. The authors assume no liability for misuse of this software.

## Support

For issues, questions, or contributions, please open an issue on the project repository.

