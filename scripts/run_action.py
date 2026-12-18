#!/usr/bin/env python3
"""Entrypoint wrapper executed by action.yml and local CLI invocations."""

from __future__ import annotations

import sys
from pathlib import Path

_SRC_DIR = Path(__file__).resolve().parent.parent / "src"
if str(_SRC_DIR) not in sys.path:
    sys.path.insert(0, str(_SRC_DIR))

from ensemble_skill_ci.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
