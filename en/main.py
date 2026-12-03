"""
main.py — command-line (CLI) entry point

This file is now just a thin wrapper over core/scan_runner.py. The same
full logic (recon → seed hunters → run → report) is called both from here and
from the web dashboard — a single version of the code, two entry points.

Usage:
    cp config/scope.example.json config/scope.json     # and fill it with the real scope
    cp config/auth.example.json config/auth.json        # optional, for IDOR testing
    cp config/settings.example.json config/settings.json
    export GEMINI_API_KEY=...
    python main.py

Or bring up the web dashboard instead and press the "Start scan" button there:
    cd dashboard && python app.py
"""

from core.scan_runner import run_scan

if __name__ == "__main__":
    run_scan()
    print("\nTo see the live dashboard (including history, reports, and the bounty tracker): cd dashboard && python app.py")
