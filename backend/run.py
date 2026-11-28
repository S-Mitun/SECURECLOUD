"""
SecureCloud - Server Runner

Local:      python backend/run.py            (auto-reload, 127.0.0.1:8000)
Container:  python backend/run.py            (production, 0.0.0.0:$PORT)
"""

import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import uvicorn  # noqa: E402

from backend.app.config import IS_PRODUCTION, HOSTING_PLATFORM, PORT  # noqa: E402

if __name__ == "__main__":
    in_container = IS_PRODUCTION or HOSTING_PLATFORM != "local" or bool(os.getenv("PORT"))
    host = os.getenv("HOST", "0.0.0.0" if in_container else "127.0.0.1")
    reload = not IS_PRODUCTION and os.getenv("RELOAD", "1") == "1" and not in_container

    print(f"Starting SecureCloud on http://{host}:{PORT} (production={IS_PRODUCTION}, platform={HOSTING_PLATFORM})")
    uvicorn.run(
        "backend.app.main:app",
        host=host,
        port=PORT,
        reload=reload,
        reload_dirs=[os.path.join(BASE_DIR, "backend")] if reload else None,
        proxy_headers=True,
        forwarded_allow_ips="*",
        # Single worker: rate limiting and telemetry counters are in-process.
        workers=1,
        log_level=os.getenv("LOG_LEVEL", "info").lower(),
    )
