"""Backport libexpat PR #1535 to CPython 3.13.18's bundled Expat.

This complements the duplicate-attribute fix from PR #1537. It indexes only
value-bearing default attributes, so storeAtts() does not scan every valueless
#IMPLIED/#REQUIRED declaration for every element start.

Upstream merge commit: d6febd894fd9e1df62af203d16bd478f7e7e50b4
CVE: CVE-2026-141595
The script is intentionally tied to the pinned CPython 3.13.18 source shape
and fails closed if any expected block differs.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys


def replace_exact(
    source: str, old: str, new: str, label: str, expected: int = 1
) -> str:
    count = source.count(old)
    if count != expected:
        raise SystemExit(
            f"{label}: expected {expected} exact source match(es), found {count}"
        )
    return source.replace(old, new, expected)


OLD_ELEMENT_TYPE = """  size_t nDefaultAtts;
  size_t allocDefaultAtts;
  DEFAULT_ATTRIBUTE *defaultAtts;
  HASH_TABLE defaultAttForName;
"""

NEW_ELEMENT_TYPE = """  size_t nDefaultAtts;
  size_t allocDefaultAtts;
  DEFAULT_ATTRIBUTE *defaultAtts;
  size_t nValueDefaultIndex;
  size_t *valueDefaultIndex;
  HASH_TABLE defaultAttForName;
"""

OLD_DEFAULT_LOOP = """  /* do attribute defaulting */
  for (size_t i = 0; i < nDefaultAtts; i++) {
    const DEFAULT_ATTRIBUTE *da = elementType->defaultAtts + i;
    if (! (da->id->name)[-1] && da->value) {
"""

NEW_DEFAULT_LOOP = """  /* do attribute defaulting */
  for (size_t i = 0; i < elementType->nValueDefaultIndex; i++) {
    const DEFAULT_ATTRIBUTE *da =
        elementType->defaultAtts + elementType->valueDefaultIndex[i];
    if (! (da->id->name)[-1]) {
"""

OLD_GROW_BLOCK = """    /* Detect and prevent integer overflow. */
    if (count > SIZE_MAX / sizeof(DEFAULT_ATTRIBUTE)) {
      return 0;
    }

    DEFAULT_ATTRIBUTE *const temp = REALLOC(
        parser, type->defaultAtts, (count * sizeof(DEFAULT_ATTRIBUTE)));
    if (temp == NULL)
      return 0;
    type->allocDefaultAtts = count;
    type->defaultAtts = temp;
"""

NEW_GROW_BLOCK = """    /* Detect and prevent integer overflow. */
    if (count > SIZE_MAX / sizeof(DEFAULT_ATTRIBUTE) ||
        count > SIZE_MAX / sizeof(size_t)) {
      return 0;
    }

    /* Grow the index first; a later DEFAULT_ATTRIBUTE allocation failure
     * leaves a valid, possibly over-allocated index for the next retry. */
    size_t *const tempIndex = REALLOC(
        parser, type->valueDefaultIndex, (count * sizeof(size_t)));
    if (tempIndex == NULL)
      return 0;
    type->valueDefaultIndex = tempIndex;

    DEFAULT_ATTRIBUTE *const temp = REALLOC(
        parser, type->defaultAtts, (count * sizeof(DEFAULT_ATTRIBUTE)));
    if (temp == NULL)
      return 0;
    type->allocDefaultAtts = count;
    type->defaultAtts = temp;
"""

OLD_APPEND = """  type->nDefaultAtts += 1;
  return 1;
"""

NEW_APPEND = """  if (value)
    type->valueDefaultIndex[type->nValueDefaultIndex++] = type->nDefaultAtts;
  type->nDefaultAtts += 1;
  return 1;
"""

OLD_FREE_BLOCK = """    hashTableDestroy(&(e->defaultAttForName));
    FREE(parser, e->defaultAtts);
"""

NEW_FREE_BLOCK = """    hashTableDestroy(&(e->defaultAttForName));
    FREE(parser, e->defaultAtts);
    FREE(parser, e->valueDefaultIndex);
"""

OLD_DTD_COPY_ALLOC = """    if (oldE->nDefaultAtts) {
      /* Detect and prevent integer overflow. */
      if (oldE->nDefaultAtts > SIZE_MAX / sizeof(DEFAULT_ATTRIBUTE)) {
        return 0;
      }
      newE->defaultAtts
          = MALLOC(parser, oldE->nDefaultAtts * sizeof(DEFAULT_ATTRIBUTE));
      if (! newE->defaultAtts) {
        return 0;
      }
    }
"""

NEW_DTD_COPY_ALLOC = """    if (oldE->nDefaultAtts) {
      /* Detect and prevent integer overflow. */
      if (oldE->nDefaultAtts > SIZE_MAX / sizeof(DEFAULT_ATTRIBUTE) ||
          oldE->nDefaultAtts > SIZE_MAX / sizeof(size_t)) {
        return 0;
      }
      newE->valueDefaultIndex
          = MALLOC(parser, oldE->nDefaultAtts * sizeof(size_t));
      if (! newE->valueDefaultIndex) {
        return 0;
      }
      newE->defaultAtts
          = MALLOC(parser, oldE->nDefaultAtts * sizeof(DEFAULT_ATTRIBUTE));
      if (! newE->defaultAtts) {
        FREE(parser, newE->valueDefaultIndex);
        newE->valueDefaultIndex = NULL;
        return 0;
      }
    }
"""

OLD_DTD_COPY_INDEX = """    newE->allocDefaultAtts = newE->nDefaultAtts = oldE->nDefaultAtts;
    if (oldE->prefix)
"""

NEW_DTD_COPY_INDEX = """    newE->allocDefaultAtts = newE->nDefaultAtts = oldE->nDefaultAtts;
    newE->nValueDefaultIndex = oldE->nValueDefaultIndex;
    if (oldE->nValueDefaultIndex)
      memcpy(newE->valueDefaultIndex, oldE->valueDefaultIndex,
             oldE->nValueDefaultIndex * sizeof(size_t));
    if (oldE->prefix)
"""


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit(
            "usage: apply_expat_valueless_default_patch.py PATH_TO_XMLPARSE_C"
        )
    path = Path(sys.argv[1])
    if not path.is_file():
        raise SystemExit(f"CPython Expat source file is missing: {path}")

    source = path.read_text(encoding="utf-8")
    if "if (value || isId)" in source:
        raise SystemExit(
            "CVE-2026-137992 patch #1537 must be applied before this #1535 patch"
        )
    if "valueDefaultIndex" in source or "nValueDefaultIndex" in source:
        raise SystemExit("CVE-2026-141595 patch appears to be already applied")

    patched = source
    patched = replace_exact(
        patched, OLD_ELEMENT_TYPE, NEW_ELEMENT_TYPE, "ELEMENT_TYPE index fields"
    )
    patched = replace_exact(
        patched, OLD_DEFAULT_LOOP, NEW_DEFAULT_LOOP, "storeAtts value index"
    )
    patched = replace_exact(
        patched, OLD_GROW_BLOCK, NEW_GROW_BLOCK, "defineAttribute index allocation"
    )
    patched = replace_exact(
        patched, OLD_APPEND, NEW_APPEND, "defineAttribute index append"
    )
    patched = replace_exact(
        patched, OLD_FREE_BLOCK, NEW_FREE_BLOCK, "DTD index cleanup", expected=2
    )
    patched = replace_exact(
        patched, OLD_DTD_COPY_ALLOC, NEW_DTD_COPY_ALLOC, "DTD copy index allocation"
    )
    patched = replace_exact(
        patched, OLD_DTD_COPY_INDEX, NEW_DTD_COPY_INDEX, "DTD copy index contents"
    )

    required = (
        "size_t nValueDefaultIndex;",
        "size_t *valueDefaultIndex;",
        "for (size_t i = 0; i < elementType->nValueDefaultIndex; i++)",
        "type->valueDefaultIndex[type->nValueDefaultIndex++] = type->nDefaultAtts;",
        "FREE(parser, e->valueDefaultIndex);",
    )
    for token in required:
        if token not in patched:
            raise SystemExit(f"post-patch verification failed: missing {token!r}")

    path.write_text(patched, encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print("EXPAT_CVE_2026_141595_PATCH=APPLIED")
    print("EXPAT_UPSTREAM_PR=1535")
    print("EXPAT_UPSTREAM_MERGE=d6febd894fd9e1df62af203d16bd478f7e7e50b4")
    print(f"EXPAT_XMLPARSE_SHA256={digest}")


if __name__ == "__main__":
    main()
