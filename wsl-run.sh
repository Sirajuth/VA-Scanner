#!/usr/bin/env bash
# Execute project commands in WSL2 Ubuntu from the project root.
set -euo pipefail
cd "/mnt/d/01. MY FOLDER/PROJECT/VA-Scanner"
exec bash -lc "$*"