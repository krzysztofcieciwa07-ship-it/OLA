"""Regression test for CVE-2026-137992 in CPython's bundled Expat.

Repeated non-ID #IMPLIED declarations used to inflate the default-attribute
table. Repeated element instances then made storeAtts() perform quadratic work.
This test runs against the exact interpreter built inside the container.
"""
from __future__ import annotations

import statistics
import time
from xml.parsers import expat


def document(size: int) -> str:
    declarations = "<!ATTLIST item repeated CDATA #IMPLIED>" * size
    instances = "<item/>" * size
    return f"<!DOCTYPE root [{declarations}]><root>{instances}</root>"


def measure(size: int) -> float:
    payload = document(size)
    started = time.perf_counter()
    parser = expat.ParserCreate()
    parser.Parse(payload, True)
    return time.perf_counter() - started


def main() -> None:
    measure(1_000)
    small = statistics.median(measure(40_000) for _ in range(2))
    large = statistics.median(measure(80_000) for _ in range(2))
    ratio = large / max(small, 0.001)
    print(
        "EXPAT_DUPLICATE_ATTLIST_REGRESSION "
        f"small_40k={small:.4f}s large_80k={large:.4f}s ratio={ratio:.2f}"
    )
    if large > 2.5 or ratio > 3.0:
        raise SystemExit(
            "Expat duplicate ATTLIST complexity regression detected: "
            f"large={large:.4f}s ratio={ratio:.2f}"
        )


if __name__ == "__main__":
    main()
