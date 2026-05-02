# Greenwitch University — Event Portal

## Quick Start
1. Install: pip install flask pandas matplotlib Pillow
2. Run:     python app.py
3. Open:    http://127.0.0.1:5000

## Admin Dashboard
URL:      http://127.0.0.1:5000  → Admin Login
Username: admin
Password: Admin@12345

## Folder Structure
greenwitch/
  app.py              ← Flask backend
  requirements.txt
  templates/
    index.html        ← Full SPA frontend
  static/
    campus.js         ← Campus image (base64)
  greenwitch.db       ← SQLite DB (auto-created)
