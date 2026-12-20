"""Web UI server launcher."""

from __future__ import annotations

import logging
import threading
import time
import webbrowser

import uvicorn

from sre_secret_manager.ui.api import app

logger = logging.getLogger("sre_secret_manager.ui")


def start_ui_server(
    host: str = "127.0.0.1",
    port: int = 8000,
    open_browser: bool = False,
) -> None:
    """Launch the local SRE Secret Management Portal."""
    url = f"http://{host}:{port}"
    logger.info("Starting local SRE Secret Manager UI at %s", url)

    if open_browser:

        def _open() -> None:
            time.sleep(1.0)
            try:
                import os

                null_fd = os.open(os.devnull, os.O_WRONLY)
                save_stderr = os.dup(2)
                try:
                    os.dup2(null_fd, 2)
                    webbrowser.open(url)
                finally:
                    os.dup2(save_stderr, 2)
                    os.close(save_stderr)
                    os.close(null_fd)
            except Exception:
                webbrowser.open(url)

        threading.Thread(target=_open, daemon=True).start()

    uvicorn.run(app, host=host, port=port, log_level="warning")
