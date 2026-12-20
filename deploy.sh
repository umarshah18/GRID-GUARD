#!/bin/bash
# GRID GUARD — Deployment Script
set -e

echo "================================================"
echo "  GRID GUARD — Deployment"
echo "================================================"

cd "$(dirname "$0")"

echo "[1/4] Stopping any existing containers..."
docker compose down 2>/dev/null || true

echo "[2/4] Building images..."
docker compose build

echo "[3/4] Starting services..."
docker compose up -d

echo "[4/4] Checking health..."
sleep 5
docker compose ps

echo ""
echo "================================================"
echo "  GRID GUARD is running"
echo "  Dashboard: http://localhost:5000"
echo "  Login:     admin@gridguard.com / gridguard123"
echo "================================================"
