FROM python:3.11-slim

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements
COPY pyproject.toml setup.py ./
COPY decoy_honeypot ./decoy_honeypot

# Install Python dependencies
RUN pip install --no-cache-dir -e .

# Create directories for decoys and data
RUN mkdir -p /app/decoys /app/data

# Set environment variables
ENV PYTHONUNBUFFERED=1

# Default command
CMD ["python", "-m", "decoy_honeypot.cli", "start", "--config", "/app/config.yml"]

