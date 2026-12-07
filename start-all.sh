#!/bin/bash

# FOSS-CHERUB Local-First Startup Script
# Starts the FastAPI backend (SQLite-backed) and Next.js frontend.

echo "=========================================="
echo "FOSS-CHERUB Application Startup"
echo "=========================================="
echo ""

SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" && pwd )"
cd "$SCRIPT_DIR"

# Clean up any existing backend/frontend processes
echo "[1/3] Cleaning up existing processes..."
pkill -f "backend/api.py" 2>/dev/null || true
pkill -f "uvicorn backend.api:app" 2>/dev/null || true
pkill -f "next dev" 2>/dev/null || true
sleep 2

rm -rf foss-cherub-ui/.next/dev/lock 2>/dev/null || true

# Start Backend API (run from repo root so local SQLite DB & paths resolve consistently)
echo "[2/3] Starting Backend API on http://127.0.0.1:8082..."
python3 "$SCRIPT_DIR/backend/api.py" > /tmp/backend.log 2>&1 &
BACKEND_PID=$!
echo "Backend PID: $BACKEND_PID"

sleep 3

# Start Frontend
echo "[3/3] Starting Frontend on http://localhost:3002..."
cd "$SCRIPT_DIR/foss-cherub-ui"
PORT=3002 npm run dev > /tmp/frontend.log 2>&1 &
FRONTEND_PID=$!
echo "Frontend PID: $FRONTEND_PID"

echo ""
echo "=========================================="
echo "✓ FOSS-CHERUB is running!"
echo "=========================================="
echo ""
echo "Frontend: http://localhost:3002"
echo "Backend:  http://127.0.0.1:8082"
echo "Database: SQLite (${FOSS_CHERUB_DB_PATH:-foss_cherub.db})"
echo ""
echo "Backend logs:  tail -f /tmp/backend.log"
echo "Frontend logs: tail -f /tmp/frontend.log"
echo ""
echo "To stop the application, run:"
echo "  kill $BACKEND_PID $FRONTEND_PID"
echo "=========================================="

wait
