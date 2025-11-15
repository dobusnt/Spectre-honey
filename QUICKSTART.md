# Quick Start Guide

Get up and running with the Decoy Honeypot in 5 minutes.

## Step 1: Install Dependencies

```bash
pip install -e .
```

## Step 2: Initialize

```bash
python cli.py init
```

This creates `config.yml` and generates an encryption key.

## Step 3: Seed Decoy Files

```bash
python cli.py seed --count 10
```

This creates 10 decoy files in the default directory (`./decoys`).

## Step 4: Start Monitoring

```bash
python cli.py start
```

The monitor is now watching for access attempts.

## Step 5: Test It

In another terminal, simulate access to a decoy:

```bash
# Find a decoy file
ls decoys/

# Simulate reading it
python demo_simulate_access.py decoys/confidential_document_*.txt --operation read
```

## Step 6: Check Status

```bash
# In the original terminal, press Ctrl+C to stop monitoring
# Then check status
python cli.py status --recent
```

## Next Steps

- Edit `config.yml` to configure alerting (webhook, email, syslog)
- Enable the web UI by setting `webui.enabled: true` in config
- Add more decoy templates in `decoys.yml`
- Deploy as a service (see README.md for systemd/Windows service examples)

## Troubleshooting

**Monitor not starting?**
- Check that target directories exist
- Verify file permissions

**No events recorded?**
- Ensure decoy files are registered: `python cli.py status`
- Test with the demo script: `python demo_simulate_access.py <decoy_file>`

**Need help?**
- See README.md for detailed documentation
- Check configuration in `config.yml`

