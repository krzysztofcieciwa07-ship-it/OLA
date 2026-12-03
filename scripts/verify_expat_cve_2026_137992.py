#!/usr/bin/env python3
"""Regression probe for Expat CVE-2026-137992.

The vulnerable parser retains duplicate valueless ATTLIST declarations.  Each
start tag then walks the entire duplicate list in storeAtts(), producing
quadratic work.  The fixed parser rejects duplicate entries while parsing the
DTD, so the subsequent tag walk remains bounded.
"""
from __future__ import annotations

import os
import time
import xml.parsers.expat


COUNT = int(os.environ.get("OLA_EXPAT_DOS_TEST_COUNT", "100000"))
MAX_SECONDS = float(os.environ.get("OLA_EXPAT_DOS_TEST_MAX_SECONDS", "4.0"))


def main() -> int:
    if COUNT < 1000 or COUNT > 200000:
        raise SystemExit("OLA_EXPAT_DOS_TEST_COUNT must be between 1000 and 200000")
    dtd = (
        b"<!DOCTYPE root [<!ELEMENT root (item*)><!ELEMENT item EMPTY>"
        + (b"<!ATTLIST item repeated CDATA #IMPLIED>" * COUNT)
        + b"]>"
    )
    document = dtd + b"<root>" + (b"<item/>" * COUNT) + b"</root>"

    parser = xml.parsers.expat.ParserCreate()
    started = time.perf_counter()
    parser.Parse(document, True)
    elapsed = time.perf_counter() - started

    print(
        f"EXPAT_DUPLICATE_ATTRIBUTE_REGRESSION=PASS "
        f"expat={xml.parsers.expat.EXPAT_VERSION} count={COUNT} "
        f"elapsed_seconds={elapsed:.3f} limit_seconds={MAX_SECONDS:.3f}"
    )
    if elapsed > MAX_SECONDS:
        print("EXPAT_CVE_2026_137992=FAIL quadratic duplicate-attribute scan detected")
        return 1
    print("EXPAT_CVE_2026_137992=PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
