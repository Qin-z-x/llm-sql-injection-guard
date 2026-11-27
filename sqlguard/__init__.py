"""sql-guard: lint model-generated SQL for injection patterns."""

from .core import (
    FIXES,
    Finding,
    VERSION,
    detect_source,
    report,
    scan_code,
    scan_sql,
    scan_text,
    summarize,
)

__version__ = VERSION
__all__ = ["FIXES", "Finding", "VERSION", "detect_source", "report", "scan_code", "scan_sql", "scan_text", "summarize", "__version__"]
