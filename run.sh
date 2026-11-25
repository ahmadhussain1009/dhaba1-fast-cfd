#!/usr/bin/env bash
set -e
cd "$(dirname "$0")"
source venv/bin/activate
python3 -c "import app; app.init_db()"
echo "Starting Dhaba 1 FAST NUCES CFD (Software Developed by Konta Brothers) on port 5000..."
exec gunicorn -k gthread -w 1 --threads 1000 -b 0.0.0.0:5000 app:app
