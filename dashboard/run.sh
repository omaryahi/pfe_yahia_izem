#!/bin/bash
# ICS IDS Dashboard — Launch Script
# Run this from the dashboard directory INSIDE the Python 3.11 venv:
#   source venv_tf/bin/activate && sudo ./run.sh

set -e

DASHBOARD_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$DASHBOARD_DIR"

# Activate venv if not already active
if [ -z "$VIRTUAL_ENV" ]; then
    if [ -f "$DASHBOARD_DIR/venv_tf/bin/activate" ]; then
        source "$DASHBOARD_DIR/venv_tf/bin/activate"
    fi
fi

echo "=============================================="
echo "  🛡️  ICS IDS Dashboard — Launch"
echo "=============================================="
echo ""

PYTHON=$(command -v python3 || command -v python)
echo "Using: $($PYTHON --version) at $PYTHON"

# 0. Check root / capabilities for packet capture
if [ "$EUID" -ne 0 ]; then
    echo "⚠️  WARNING: Not running as root."
    echo "   Live packet capture requires root or CAP_NET_RAW capability."
    echo "   To enable capture, run: sudo ./run.sh"
    echo "   Or set capabilities: sudo setcap cap_net_raw+ep \$($PYTHON -c 'import sys; print(sys.executable)')"
    echo ""
fi

# 1. Syntax check
echo "🔍 Running syntax checks..."
$PYTHON -c "
import ast, os, sys
files = [
    'config.py', 'data/simulator.py',
    'components/charts.py', 'components/cards.py', 'components/tables.py',
    'pages/overview.py','pages/dnp3.py','pages/modbus.py','pages/iec104.py',
    'pages/alerts.py','pages/analytics.py','pages/pcap_analysis.py',
    'pages/system_status.py','app.py',
    'services/__init__.py',
    'services/event_bus.py','services/protocol_detector.py',
    'services/capture_engine.py','services/flow_manager.py',
    'services/classifier_service.py','services/traffic_processor.py',
    'services/modbus_features.py', 'services/dnp3_features.py',
    'services/iec104_features.py',
]
errors = []
for f in files:
    if not os.path.exists(f):
        print(f'  ⚠️  {f} — not found (skipping)')
        continue
    try:
        with open(f) as fh: ast.parse(fh.read())
        print(f'  ✅ {f}')
    except SyntaxError as e:
        print(f'  ❌ {f}: {e}')
        errors.append(f)
if errors:
    sys.exit(1)
print()
print('All files passed syntax check.')
"
echo ""

# 2. Check TF availability
$PYTHON -c "
try:
    import tensorflow as tf
    print(f'✅ TensorFlow {tf.__version__} — ML inference enabled')
except ImportError:
    print('⚠️  TensorFlow not found — ML predictions disabled.')
    print('   Create the venv: python3.11 -m venv venv_tf')
    print('   Then: source venv_tf/bin/activate && pip install -r requirements.txt')
    sys.exit(1)
" 2>&1 || true

# 3. Launch
echo "🚀 Starting dashboard on http://localhost:8501"
echo "   Press Ctrl+C to stop."
echo ""
$PYTHON -m streamlit run app.py \
    --server.port 8501 \
    --server.headless false \
    --browser.gatherUsageStats false \
    --theme.base dark
