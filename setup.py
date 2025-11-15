from setuptools import setup, find_packages

setup(
    name="decoy-honeypot",
    version="1.0.0",
    packages=find_packages(),
    install_requires=[
        "watchdog>=3.0.0",
        "psutil>=5.9.0",
        "cryptography>=41.0.0",
        "pyyaml>=6.0",
        "flask>=3.0.0",
        "requests>=2.31.0",
    ],
    python_requires=">=3.8",
    entry_points={
        "console_scripts": [
            "decoy-honeypot=decoy_honeypot.cli:main",
        ],
    },
)

