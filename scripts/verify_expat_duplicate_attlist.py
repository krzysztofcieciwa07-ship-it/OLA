"""Regression tests for CVE-2026-137992 in CPython's bundled Expat.

Repeated non-ID #IMPLIED declarations must be deduplicated, and the first
declaration must remain binding even when a later declaration supplies a
default value. The timing check also guards against duplicate-table growth.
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



def verify_first_declaration_remains_binding() -> None:
    # XML 1.0: the first attribute declaration is binding. A later default
    # value must not turn an earlier valueless #IMPLIED declaration into a
    # defaulted attribute.
    dtd = (
        "<!DOCTYPE root ["
        "<!ATTLIST item mode CDATA #IMPLIED>"
        "<!ATTLIST item mode CDATA 'later-value'>"
        "]>"
    )

    def parse_item(suffix: str) -> dict[str, str]:
        observed: list[dict[str, str]] = []
        parser = expat.ParserCreate()

        def on_start(name: str, attributes: dict[str, str]) -> None:
            if name == "item":
                observed.append(dict(attributes))

        parser.StartElementHandler = on_start
        parser.Parse(dtd + "<root><item" + suffix + "/></root>", True)
        if len(observed) != 1:
            raise AssertionError(f"expected one item element, got {len(observed)}")
        return observed[0]

    omitted = parse_item("")
    supplied = parse_item(" mode='operator-value'")
    if omitted != {}:
        raise AssertionError(
            f"a later duplicate default must be ignored, got {omitted!r}"
        )
    if supplied != {"mode": "operator-value"}:
        raise AssertionError(
            f"an explicitly supplied #IMPLIED attribute must be retained, got {supplied!r}"
        )
    print("EXPAT_DUPLICATE_ATTLIST_FIRST_DECLARATION=PASS")



def main() -> None:
    verify_first_declaration_remains_binding()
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
