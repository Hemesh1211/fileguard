"""Convenience launcher for FileGuard."""

import os

from app import create_app


def main() -> None:
    host = os.environ.get("FILEGUARD_HOST", "127.0.0.1")
    port = int(os.environ.get("FILEGUARD_PORT", "5050"))
    print(f"\n  FileGuard — File Integrity Monitoring System")
    print(f"  Dashboard URL: http://{host}:{port}")
    print(f"  Press Ctrl+C to stop.\n")
    application = create_app(auto_start_monitor=True, seed_demo=True)
    # use_reloader=False prevents duplicate Watchdog observer threads
    application.run(host=host, port=port, debug=False, threaded=True, use_reloader=False)


if __name__ == "__main__":
    main()
