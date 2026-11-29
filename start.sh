#!/usr/bin/env bash
# SecureCode AI (SOC-AI) — Single Command Runner
# Developer: Yashi Goel
# Starts both FastAPI Backend & React Frontend together

set -e

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"

echo "=========================================================="
echo "  Starting SOC-AI (SecureCode AI) by Yashi Goel"
echo "=========================================================="

# Cleanup background processes on exit (Ctrl+C)
cleanup() {
    echo ""
    echo "[!] Stopping all SOC-AI services..."
    kill $(jobs -p) 2>/dev/null || true
    exit 0
}
trap cleanup SIGINT SIGTERM EXIT

# 1. Start FastAPI Backend
echo "[1/2] Starting FastAPI Backend on http://localhost:8000 ..."
cd "$DIR/backend"
"$DIR/backend/.venv/bin/python" main.py &

# Wait for backend to be ready
sleep 1.5

# 2. Start React Frontend
echo "[2/2] Starting React Vite Frontend on http://localhost:5173 ..."
cd "$DIR/react"
npm run dev &

echo ""
echo "=========================================================="
echo "  ✓ Both services are running together!"
echo "  ➜ Frontend UI:  http://localhost:5173"
echo "  ➜ Backend API:  http://localhost:8000"
echo "  ➜ Swagger Docs: http://localhost:8000/docs"
echo "  Press Ctrl+C anytime to stop both."
echo "=========================================================="
echo ""

# Wait for both processes
wait
