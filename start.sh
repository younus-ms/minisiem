#!/usr/bin/env bash
# MiniSIEM launcher for Linux and macOS
set -e
cd "$(dirname "$0")"
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js 18+ is required: https://nodejs.org"
  exit 1
fi
exec node server/main.js
