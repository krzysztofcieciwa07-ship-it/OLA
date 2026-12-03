#!/usr/local/bin/python3
"""Build-time regression check for CVE-2026-137992 in CPython's bundled Expat."""
from __future__ import annotations

import os
import time
from xml.parsers import expat

REPEATED_DECLARATIONS = int(os.getenv("EXPAT_ATTLIST_REPEAT_COUNT", "100000"))
MAX_SECONDS = float(os.getenv("EXPAT_ATTLIST_MAX_SECONDS", "3.0"))

if REPEATED_DECLARATIONS < 1000 or REPEATED_DECLARATIONS > 250000:
    raise SystemExit("EXPAT_ATTLIST_REPEAT_COUNT is outside the safe test bounds")
if not 0.1 <= MAX_SECONDS <= 10.0:
    raise SystemExit("EXPAT_ATTLIST_MAX_SECONDS is outside the safe test bounds")

declarations = b"<!ATTLIST r a CDATA #IMPLIED>" * REPEATED_DECLARATIONS
document_type = b"<!DOCTYPE r [" + declarations + b"]>"
body = b'<r a="x">' + b'<r a="x"/>' * REPEATED_DECLARATIONS + b"</r>"
payload = document_type + body

parser = expat.ParserCreate()
started = time.perf_counter()
parser.Parse(payload, True)
elapsed = time.perf_counter() - started

print(
    "EXPAT_ATTLIST_REGRESSION="
    f"{elapsed:.3f}s/{MAX_SECONDS:.3f}s "
    f"repeat_count={REPEATED_DECLARATIONS} "
    f"expat_version={expat.EXPAT_VERSION}"
)
if elapsed > MAX_SECONDS:
    raise SystemExit(
        "CVE-2026-137992 regression check failed: duplicate ATTLIST parsing "
        f"took {elapsed:.3f}s (limit {MAX_SECONDS:.3f}s)"
    )
print("EXPAT_CVE_2026_137992=PATCHED_AND_PERFORMANCE_CHECK_PASS")
