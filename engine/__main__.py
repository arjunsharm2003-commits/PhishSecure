"""`python -m engine` entry point: the desktop app.

Starts the Tk window (main thread), the tray icon, the local API on 127.0.0.1:8000 and
the download guard. See engine/app.py for the threading design.
For the API alone (with auto-reload while developing):
    python -m uvicorn engine.api:app --host 127.0.0.1 --port 8000 --reload
"""

from engine.app import main

if __name__ == "__main__":
    main()
