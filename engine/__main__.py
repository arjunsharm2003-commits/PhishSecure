"""`python -m engine` entry point.

Phase 1: starts only the local API. Phase 4 adds the tray icon, app window and
download guard (Tk will then own the main thread and uvicorn moves to a background thread).
"""

import logging

import uvicorn

from engine import config


def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s"
    )
    uvicorn.run("engine.api:app", host=config.API_HOST, port=config.API_PORT, log_level="info")


if __name__ == "__main__":
    main()
