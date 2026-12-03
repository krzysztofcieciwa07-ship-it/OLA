# OLA container baseline remediation — CVE-2026-137992

**State:** candidate implementation, Draft PR only. No production image has been approved or deployed.

## Reason

The previous Debian 13.8 candidate was blocked by the exact-image Trivy scan. One finding was CVE-2026-137992 in Expat, affecting repeated duplicate non-ID `#IMPLIED` / `#REQUIRED` attribute declarations. The vulnerable branch in CPython 3.13.18's bundled Expat only performed duplicate detection when `value` was present or the attribute was an ID attribute.

The upstream fix was merged in `libexpat/libexpat#1537` on 2026-11-30. Debian packages had not yet published the fixed system package when the previous image report was examined. This candidate ports that exact logic change into the bundled Expat source shipped with the official CPython 3.13.18 source release.

## Build controls

- Start from Alpine 3.24 and build CPython 3.13.18 from the official python.org source archive.
- Verify the source archive SHA-256 and the upstream Python release signature before extracting it.
- Apply `docker/patches/cpython-3.13.18-expat-cve-2026-137992.patch` to `Modules/expat/xmlparse.c` before configure/compile.
- Run a build-time regression workload with 100,000 repeated `ATTLIST` declarations and matching elements. The patched parser must complete within 3.0 seconds; the known unpatched local parser took about 6.3 seconds on the same input.
- Pin `cryptography==51.0.0` directly and retain `psycopg[binary]==3.3.9`; both have CPython 3.13 musllinux wheels.
- Run `pip check`, import/version checks, and retain the non-root runtime user, read-only application tree, writable data volume only, source revision label, and build-info record.

## Release verification

The final production workflow scans the exact `ola-release-image.tar` archive with Trivy 0.77.0. CRITICAL and HIGH findings fail the job, including findings without an available fix. It also generates an SPDX SBOM, attests source/image/SBOM subjects and verifies those attestations. A successful build-time Expat regression test does not replace the exact-image vulnerability scan.

## Remaining human gates

- Review upstream patch provenance and its adaptation to CPython 3.13.18.
- Confirm the Docker build's regression test passes.
- Confirm exact-image Trivy returns zero HIGH/CRITICAL entries.
- Review all other package findings and the SBOM.
- Independent security review and explicit release approval.

A green image build alone is not production authorization.
