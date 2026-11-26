"""
src/tests/data/inspector_patterns.py

Pure data constants for HTTP response security inspection.

Extracted from src/tests/helpers/response_inspector.py to follow the project
convention that raw test data (wordlists, payload sets, pattern tuples) lives
in src/tests/data/ rather than inside helper modules that contain logic.

Sibling data module in this package:
    ssrf_payloads.py    -- SSRF target URLs and encoding variants, for test 7.2

Dependency rule
---------------
This module imports only from stdlib.  It must never import from src.core,
src.tests, src.engine, or any third-party library.  It contains no logic --
only constant definitions evaluated once at import time.

Consumers
---------
    src/tests/helpers/response_inspector.py
        -- imports STACK_TRACE_PATTERNS and uses it in contains_stack_trace(),
           for test 6.1.
"""

from __future__ import annotations

# ---------------------------------------------------------------------------
# Stack trace / framework leakage patterns
# ---------------------------------------------------------------------------

# Substrings that indicate a server-side exception was included in the response.
# Methodology reference: guarantee 6.1 -- error handling and information disclosure
# (docs/05-tests/domain-6/6-1-information-disclosure.md).
#
# The oracle for test 6.1 states that response bodies must not contain class
# names, file paths, database errors or exception messages.  Each string here is a case-
# insensitive substring match applied by contains_stack_trace() in
# response_inspector.py.
STACK_TRACE_PATTERNS: tuple[str, ...] = (
    # Java / Spring Boot
    "at com.",
    "at org.",
    "at java.",
    "at sun.",
    "Caused by:",
    "java.lang.",
    "java.io.",
    "java.sql.",
    "org.springframework.",
    "Exception in thread",
    # Python
    "Traceback (most recent call last)",
    'File "/',
    "File '/",
    '.py", line',
    # Node.js
    "at Object.",
    "at Module.",
    "at Function.",
    # A Node frame on a file ("at /usr/src/app/index.js:10:5") is caught by the
    # filesystem path pattern of response_inspector; "at /" alone matched plain
    # text ("look at /docs"), and Ruby's "app/" any URL with that segment.
    # Ruby
    ".rb:",
    # PHP
    "Stack trace:",
    "PHP Fatal error",
    "PHP Warning",
    # Database errors: literal messages from sqlmap's DBMS error list
    # (https://github.com/sqlmapproject/sqlmap/blob/master/data/xml/errors.xml),
    # only those no ordinary text contains.
    # MySQL, MariaDB
    "check the manual that corresponds to your",
    # PostgreSQL
    "syntax error at or near",
    "PSQLException",
    # Microsoft SQL Server
    "Unclosed quotation mark after the character string",
    "System.Data.SqlClient.SqlException",
    # Oracle
    "quoted string not properly terminated",
    "SQL command not properly ended",
    # SQLite
    "SQLITE_ERROR",
    "SQLite3::SQLException",
    "sqlite3.OperationalError",
    # Generic
    "NullPointerException",
    "IndexOutOfBoundsException",
    "StackOverflowError",
    "OutOfMemoryError",
)
