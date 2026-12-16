#!/usr/bin/env python3
"""Render the dashboard once. Exit non-zero if Streamlit raises."""

from __future__ import annotations

import sys
from pathlib import Path

from streamlit.testing.v1 import AppTest

ROOT = Path(__file__).resolve().parents[1]


def main() -> int:
    app = AppTest.from_file(str(ROOT / "streamlit_app.py"), default_timeout=60)
    app.run()
    if app.exception:
        print(f"streamlit_app.py failed to render: {app.exception}", file=sys.stderr)
        return 1
    if not app.metric:
        print("streamlit_app.py rendered without the summary metrics", file=sys.stderr)
        return 1
    print(f"Rendered {len(app.metric)} metrics")
    return 0


if __name__ == "__main__":
    sys.exit(main())
