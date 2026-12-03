"""Runtime regression for libexpat PR #1535 / CVE-2026-141595.

The vulnerable storeAtts() scanned every valueless #IMPLIED declaration for
every element start. The fixed implementation visits only value-bearing
defaults. This suite mirrors the upstream semantics, exercises DTD copying,
and checks the scaling relationship on the exact CPython interpreter compiled
into the candidate image.
"""
from __future__ import annotations

import statistics
import time
from xml.parsers import expat


def document(declaration_count: int, tag_count: int) -> str:
    declarations = "".join(
        f"  implied_{index} CDATA #IMPLIED\\n"
        for index in range(declaration_count)
    )
    declarations += "  valued CDATA 'expected'\\n"
    items = "<item/>" * tag_count
    return (
        "<!DOCTYPE root [\\n"
        "<!ATTLIST item\\n"
        + declarations
        + ">\\n]>\\n"
        + "<root>"
        + items
        + "</root>"
    )


def parse_attributes(source: str, element_name: str) -> list[dict[str, str]]:
    observed: list[dict[str, str]] = []
    parser = expat.ParserCreate()

    def on_start(name: str, attributes: dict[str, str]) -> None:
        if name == element_name:
            observed.append(dict(attributes))

    parser.StartElementHandler = on_start
    parser.Parse(source, True)
    return observed


def verify_implied_attribute_unspecified() -> None:
    source = (
        "<!DOCTYPE doc ["
        "<!ATTLIST doc a CDATA #IMPLIED>"
        "]>"
        "<doc/>"
    )
    observed = parse_attributes(source, "doc")
    if observed != [{}]:
        raise AssertionError(
            f"an unspecified #IMPLIED attribute must not be surfaced: {observed!r}"
        )
    print("EXPAT_IMPLIED_ATTRIBUTE_UNSPECIFIED=PASS")


def verify_implied_attribute_specified_and_normalized() -> None:
    source = (
        "<!DOCTYPE doc ["
        "<!ATTLIST doc a CDATA #IMPLIED>"
        "<!ATTLIST doc b NMTOKENS #IMPLIED>"
        "]>"
        "<doc a=' x  y ' b=' x  y '/>"
    )
    observed = parse_attributes(source, "doc")
    expected = [{"a": " x  y ", "b": "x y"}]
    if observed != expected:
        raise AssertionError(
            "explicit #IMPLIED attributes must be retained and tokenized "
            f"types normalized: expected {expected!r}, got {observed!r}"
        )
    print("EXPAT_IMPLIED_ATTRIBUTE_SPECIFIED_NORMALIZATION=PASS")


def verify_duplicate_explicit_implied_attribute_rejected() -> None:
    source = (
        "<!DOCTYPE doc ["
        "<!ATTLIST doc a CDATA #IMPLIED>"
        "]>"
        "<doc a='one' a='two'/>"
    )
    parser = expat.ParserCreate()
    expected_code = expat.errors.codes[expat.errors.XML_ERROR_DUPLICATE_ATTRIBUTE]
    try:
        parser.Parse(source, True)
    except expat.ExpatError as error:
        if error.code != expected_code:
            raise AssertionError(
                "duplicate #IMPLIED attribute raised the wrong Expat error: "
                f"expected {expected_code}, got {error.code}"
            ) from error
    else:
        raise AssertionError("duplicate explicit #IMPLIED attributes were accepted")
    print("EXPAT_IMPLIED_DUPLICATE_EXPLICIT_ATTRIBUTE=PASS")


def verify_interleaved_value_defaults() -> None:
    source = (
        "<!DOCTYPE doc ["
        "<!ATTLIST doc "
        "a CDATA #IMPLIED "
        "b CDATA 'dflt' "
        "c CDATA #IMPLIED "
        "d CDATA 'other' "
        "e CDATA #IMPLIED>"
        "]>"
        "<doc d='given'/>"
    )
    observed = parse_attributes(source, "doc")
    expected = [{"d": "given", "b": "dflt"}]
    if observed != expected:
        raise AssertionError(
            f"interleaved value defaults changed: expected {expected!r}, got {observed!r}"
        )
    print("EXPAT_INTERLEAVED_VALUE_DEFAULTS=PASS")


def verify_dtd_copy_preserves_default_index() -> None:
    source = (
        "<!DOCTYPE root ["
        "<!ENTITY ext SYSTEM 'dummy'>"
        "<!ATTLIST item implied CDATA #IMPLIED valued CDATA 'expected'>"
        "]>"
        "<root>&ext;</root>"
    )
    parent = expat.ParserCreate()
    parent.SetParamEntityParsing(expat.XML_PARAM_ENTITY_PARSING_ALWAYS)
    observed: list[dict[str, str]] = []

    def on_external_entity(context: str, base: str, system_id: str, public_id: str) -> int:
        child = parent.ExternalEntityParserCreate(context)
        if child is None:
            raise AssertionError("ExternalEntityParserCreate returned no parser")
        child.StartElementHandler = (
            lambda name, attributes: observed.append(dict(attributes))
            if name == "item"
            else None
        )
        child.Parse("<item/>", True)
        return 1

    parent.ExternalEntityRefHandler = on_external_entity
    parent.Parse(source, True)
    expected = [{"valued": "expected"}]
    if observed != expected:
        raise AssertionError(
            f"DTD copy lost or corrupted value-default index: expected {expected!r}, "
            f"got {observed!r}"
        )
    print("EXPAT_DTD_COPY_DEFAULT_INDEX=PASS")


def measure(declaration_count: int, tag_count: int) -> float:
    payload = document(declaration_count, tag_count)
    observed = 0

    def on_start(name: str, attributes: dict[str, str]) -> None:
        nonlocal observed
        if name != "item":
            return
        observed += 1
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
    verify_implied_attribute_unspecified()
    verify_implied_attribute_specified_and_normalized()
    verify_duplicate_explicit_implied_attribute_rejected()
    verify_interleaved_value_defaults()
    verify_dtd_copy_preserves_default_index()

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
