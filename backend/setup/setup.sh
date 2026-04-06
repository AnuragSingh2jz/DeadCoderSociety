#!/bin/bash

#################################################################
# LogSentinel-Pro Backend Setup for Linux/macOS
# Automated installation and configuration
#################################################################

set -e

echo "=================================================="
echo "LogSentinel-Pro Backend Distribution Setup v3.0"
echo "=================================================="
echo ""

# Check Python installation
echo "[1/5] Checking Python installation..."
if ! command -v python3 &> /dev/null; then
    echo "✗ Python3 not found. Please install Python 3.8+"
    exit 1
fi

PYTHON_VERSION=$(python3 --version)
echo "✓ Found: $PYTHON_VERSION"

# Create virtual environment
echo "[2/5] Creating virtual environment..."
if [ -d "venv" ]; then
    echo "  Virtual environment already exists (skipping)"
else
    python3 -m venv venv
    echo "✓ Virtual environment created"
fi

# Activate virtual environment
echo "[3/5] Activating virtual environment..."
source venv/bin/activate
echo "✓ Virtual environment activated"

# Install dependencies
echo "[4/5] Installing dependencies..."
pip install --upgrade pip > /dev/null
pip install -r requirements.txt > /dev/null
echo "✓ Dependencies installed"

# Verify installation
echo "[5/5] Verifying installation..."
python3 << 'EOF'
import sys
modules = ['src.alert_manager', 'src.api_handler', 'src.database_manager', 'src.dashboard_backend']
for mod in modules:
    try:
        __import__(mod)
        print(f'✓ {mod} verified')
    except ImportError as e:
        print(f'✗ {mod} failed: {e}')
        sys.exit(1)
EOF

echo ""
echo "=================================================="
echo "Setup Complete!"
echo "=================================================="
echo ""
echo "Next steps:"
echo "  1. Review configuration: docs/CONFIGURATION.md"
echo "  2. Run quick test: python scripts/quick_test.py"
echo "  3. Try demo: python scripts/demo.py"
echo ""
echo "To activate virtual environment later:"
echo "  source venv/bin/activate"
