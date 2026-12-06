"""Run CVE2WAF with `python -m cve2waf` or the `cve2waf` console script."""

from __future__ import annotations

import argparse

import uvicorn


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="cve2waf",
        description="Turn a CVE into a tested ModSecurity v2.x rule.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="Port (default: 8000)")
    parser.add_argument("--reload", action="store_true", help="Reload on code changes (development)")
    parser.add_argument(
        "--env-file",
        default=None,
        help="Optional .env file to load (requires python-dotenv, included with uvicorn[standard])",
    )
    args = parser.parse_args()

    uvicorn.run(
        "cve2waf.main:app",
        host=args.host,
        port=args.port,
        reload=args.reload,
        env_file=args.env_file,
    )


if __name__ == "__main__":
    main()
