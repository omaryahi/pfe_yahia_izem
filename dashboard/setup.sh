#!/bin/bash
set -e
DASHBOARD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DASHBOARD_DIR"

echo "=============================================="
echo "  🛡️  ICS IDS Dashboard — Python 3.11 Setup"
echo "=============================================="
echo ""

PYTHON311=$(command -v python3.11 || true)
if [ -z "$PYTHON311" ]; then
    echo "❌ python3.11 not found. Install it first:"
    echo "   sudo apt install python3.11 python3.11-venv python3.11-dev"
    echo "   Or use pyenv: pyenv install 3.11"
    exit 1
fi

VENV_DIR="$DASHBOARD_DIR/venv_tf"
if [ ! -d "$VENV_DIR" ]; then
    echo "📦 Creating virtual environment..."
    python3.11 -m venv "$VENV_DIR"
fi

source "$VENV_DIR/bin/activate"
pip install --upgrade pip setuptools wheel

echo "📦 Installing Python dependencies..."
pip install -r requirements.txt

echo ""
echo "✅ Setup complete. Run with:  source venv_tf/bin/activate && sudo ./run.sh"
