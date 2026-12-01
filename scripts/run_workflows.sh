#!/bin/bash
# End-to-End Workflow Scripts for Packet Analyzer DPI Project
# 
# This script runs two reproducible E2E workflows:
#   1. AI Analyst → Block Rule → Approve → Save → Verify
#   2. Database persistence and restart test
#
# Prerequisites:
#   - C++ DPI engine running on localhost:9000 (or disabled for API-only mode)
#   - Dashboard FastAPI running (uvicorn dashboard.server:app)
#   - SQLite database at data/dpi.db
#
# Usage: bash scripts/run_workflows.sh [1|2]
#   1  = AI Analyst block rule workflow
#   2  = Database persistence and restart workflow
#   all = Run both workflows

set -e

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DASHBOARD_DIR="$PROJECT_DIR/dashboard"
SCRIPTS_DIR="$PROJECT_DIR/scripts"

# Activate virtual environment if present
if [ -f "$DASHBOARD_DIR/.venv/bin/activate" ]; then
    source "$DASHBOARD_DIR/.venv/bin/activate"
fi

# Check if dashboard is running
check_dashboard() {
    if curl -s http://127.0.0.1:8000/health > /dev/null 2>&1; then
        echo "✅ Dashboard is running"
        return 0
    else
        echo "⚠️ Dashboard not running at http://127.0.0.1:8000"
        echo "   Start it with: uvicorn dashboard.server:app --host 127.0.0.1 --port 8000"
        return 1
    fi
}

# ============================================================================
# Workflow 1: AI Analyst → Block Rule → Approve → Save → Verify
# ============================================================================
workflow1() {
    echo "=========================================="
    echo "Workflow 1: AI Analyst → Block Rule → Approve"
    echo "=========================================="

    if ! check_dashboard; then
        echo "   Skipping (dashboard not running)"
        return 1
    fi

    echo ""
    echo "Step 1: Query AI analyst for suggestions"
    echo "  GET /api/ai/suggestions"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/ai/suggestions")
    echo "  Response: $RESULT"
    echo ""

    echo "Step 2: Verify rules API returns list"
    echo "  GET /api/rules"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/rules")
    echo "  Response: $RESULT"
    echo ""

    echo "Step 3: Approve a block rule suggestion"
    echo "  POST /api/rules/approve?kind=ip&value=10.0.0.99&reason=Port scan detected"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/rules/approve?kind=ip&value=10.0.0.99&reason=Port scan detected")
    echo "  Response: $RESULT"
    echo ""

    echo "Step 4: Verify the rule was persisted"
    echo "  GET /api/rules"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/rules")
    echo "  Response: $RESULT"
    echo ""

    echo "Step 5: Verify AI interactions were logged"
    echo "  GET /api/ai/summary"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/ai/summary")
    echo "  Response: $RESULT"
    echo ""

    echo "✅ Workflow 1 complete"
}

# ============================================================================
# Workflow 2: Database Persistence and Restart Test
# ============================================================================
workflow2() {
    echo "=========================================="
    echo "Workflow 2: Database Persistence & Restart"
    echo "=========================================="

    if ! check_dashboard; then
        echo "   Skipping (dashboard not running)"
        return 1
    fi

    echo ""
    echo "Step 1: Seed demo data"
    echo "  Running seed_demo.py"
    python "$SCRIPTS_DIR/seed_demo.py"
    echo ""

    echo "Step 2: Verify rules persist across API calls"
    echo "  GET /api/rules (before restart)"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/rules")
    echo "  Response: $RESULT"
    echo ""

    echo "Step 3: Check SQLite database directly"
    echo "  python -c \"import dashboard.db_manager as db; db.init_db(); print('DB initialized')\""
    python -c "import dashboard.db_manager as db; db.init_db(); print('DB initialized')"
    echo ""

    echo "Step 4: Verify events persist in database"
    echo "  GET /api/events"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/events?limit=10")
    echo "  Response: $RESULT"
    echo ""

    echo "Step 5: Restart dashboard (simulate)"
    echo "  Stopping dashboard..."
    # Kill any running uvicorn process
    pkill -f "uvicorn dashboard.server:app" 2>/dev/null || true
    sleep 1

    echo "  Starting dashboard again..."
    uvicorn dashboard.server:app --host 127.0.0.1 --port 8000 &
    sleep 2

    echo ""
    echo "Step 6: Verify data survived restart"
    echo "  GET /api/rules (after restart)"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/rules")
    echo "  Response: $RESULT"
    echo ""

    echo "Step 7: Verify events survived restart"
    echo "  GET /api/events"
    RESULT=$(curl -s "http://127.0.0.1:8000/api/events?limit=10")
    echo "  Response: $RESULT"
    echo ""

    echo "✅ Workflow 2 complete"
}

# ============================================================================
# Main
# ============================================================================
case "${1:-all}" in
    1)
        workflow1
        ;;
    2)
        workflow2
        ;;
    all|1|2)
        workflow1
        echo ""
        workflow2
        ;;
    *)
        echo "Usage: $0 [1|2|all]"
        echo "  1  - AI Analyst block rule workflow"
        echo "  2  - Database persistence and restart workflow"
        echo "  all - Run both workflows"
        exit 1
        ;;
esac