"""Runtime regression for libexpat PR #1535 / CVE-2026-141595.

The vulnerable storeAtts() scanned every valueless #IMPLIED declaration for
every element start. The fixed implementation visits only value-bearing
defaults. This test checks both XML semantics and the scaling relationship on
the exact CPython interpreter compiled into the candidate image.
"""
from __future__ import annotations

import statistics
import time
from xml.parsers import expat


def document(declaration_count: int, tag_count: int) -> str:
    declarations = "".join(
        f"  implied_{index} CDATA #IMPLIED\n"
        for index in range(declaration_count)
    )
    declarations += "  valued CDATA 'expected'\n"
    items = "<item/>" * tag_count
    return (
        "<!DOCTYPE root [\n"
        "<!ATTLIST item\n"
        + declarations
        + ">\n]>\n"
        + "<root>"
        + items
        + "</root>"
    )


def measure(declaration_count: int, tag_count: int) -> float:
    payload = document(declaration_count, tag_count)
    observed = 0

    def on_start(name: str, attributes: dict[str, str]) -> None:
        nonlocal observed
        if name != "item":
            return
        observed += 1
        # The valueless #IMPLIED declarations must not be surfaced as defaults.
        # The single value-bearing default must remain available on every item.
        if attributes != {"valued": "expected"}:
            raise AssertionError(
                f"unexpected default attributes for {name}: {attributes!r}"
            )

    parser = expat.ParserCreate()
    parser.StartElementHandler = on_start
    started = time.perf_counter()
    parser.Parse(payload, True)
    elapsed = time.perf_counter() - started

    if observed != tag_count:
        raise AssertionError(f"expected {tag_count} item elements, observed {observed}")
    return elapsed


def main() -> None:
    # Warm the parser before taking the two measurements.
    measure(50, 500)
    small = statistics.median(measure(500, 5_000) for _ in range(2))
    large = statistics.median(measure(1_000, 10_000) for _ in range(2))
    ratio = large / max(small, 0.002)
    print(
        "EXPAT_VALUELESS_DEFAULT_ATTRIBUTE_REGRESSION "
        f"small_500x5000={small:.4f}s "
        f"large_1000x10000={large:.4f}s ratio={ratio:.2f}"
    )
    if large > 2.5 or ratio > 3.1:
        raise SystemExit(
            "Expat valueless-default attribute complexity regression detected: "
            f"large={large:.4f}s ratio={ratio:.2f}"
        )


if __name__ == "__main__":
    main()
