"""
Pytest configuration and test environment initialization for MAREA.
"""

import os
import sys
import tempfile
from pathlib import Path

# Add backend directory to sys.path so 'app' is importable
backend_dir = Path(__file__).parent.parent
sys.path.insert(0, str(backend_dir))

# Enforce test environment and SQLite in-memory database
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = "sqlite+aiosqlite:///:memory:"
os.environ["QUARANTINE_DIR"] = str(Path(tempfile.gettempdir()) / "test_quarantine_tmp")
