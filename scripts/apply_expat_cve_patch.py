"""Apply the upstream libexpat duplicate-attribute fix to CPython's vendored Expat.

This intentionally targets the pinned CPython 3.13.18 source tree. It fails
closed if the expected vulnerable block is missing or appears more than once.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import sys

OLD = """  DEFAULT_ATTRIBUTE *att;
  if (value || isId) {
    /* The handling of default attributes gets messed up if we have
       a default which duplicates a non-default. */
    NAMED *const nameFound
        = lookup(parser, &(type->defaultAttForName), attId->name, 0);
    if (nameFound)
      return 1;
    if (isId && ! type->idAtt && ! attId->xmlns)
      type->idAtt = attId;
  }
"""

NEW = """  DEFAULT_ATTRIBUTE *att;
  NAMED *const nameFound
      = lookup(parser, &(type->defaultAttForName), attId->name, 0);
  if (nameFound)
    return 1;

  if (isId && ! type->idAtt && ! attId->xmlns)
    type->idAtt = attId;
"""


def main() -> None:
    if len(sys.argv) != 2:
        raise SystemExit("usage: apply_expat_cve_patch.py PATH_TO_XMLPARSE_C")
    path = Path(sys.argv[1])
    if not path.is_file():
        raise SystemExit(f"CPython Expat source file is missing: {path}")

    source = path.read_text(encoding="utf-8")
    matches = source.count(OLD)
    if matches != 1:
        start = source.find("defineAttribute(ELEMENT_TYPE")
        excerpt = source[start:start + 900] if start >= 0 else "defineAttribute() not found"
        raise SystemExit(
            "Expected exactly one vulnerable defineAttribute() block; "
            f"found {matches}. Source excerpt:\\n{excerpt}"
        )

    patched = source.replace(OLD, NEW, 1)
    if OLD in patched or patched.count(NEW) != 1:
        raise SystemExit("Expat source patch verification failed")
    path.write_text(patched, encoding="utf-8")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    print(f"EXPAT_CVE_2026_137992_PATCH=APPLIED")
    print(f"EXPAT_XMLPARSE_SHA256={digest}")


if __name__ == "__main__":
    main()
