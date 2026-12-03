# OLA container security baseline — candidate

**Branch:** `security/ola-alpine-python-expat-trivy-20261203`  
**Status:** Draft candidate. It is not a production image until the exact PR image passes the blocking Trivy scan and attestations.

## Changes in this candidate

- Replace the Debian 13.8 system-Python image with a minimal Alpine 3.24 build; upgrade the base repository packages before installing build/runtime dependencies and verify no system Python toolchain remains in the final image.
- Build CPython 3.13.18 from the official source archive after verifying the published SHA-256 checksum.
- Apply the upstream libexpat fix from libexpat/libexpat PR #1537 to CPython's bundled `Modules/expat/xmlparse.c` using a fail-closed exact-block source transformation. The patch moves duplicate-name detection outside the conditional that skipped `#IMPLIED` / `#REQUIRED` declarations.
- Run a parser scaling regression test during the image build. It measures 40k and 80k repeated non-ID `#IMPLIED` declarations plus matching element instances; the build fails on an absolute or super-linear time budget.
- Pin `cryptography==51.0.0` directly in runtime requirements.
- Put a blocking Trivy scan (CRITICAL,HIGH, fixed and unfixed) on the exact exported `ola-release-image.tar`, generate SPDX SBOM, create attestations on `main` pushes only, independently verify them, and record the Docker manifest-list/index digest, the Docker archive config digest, the archive SHA-256, Trivy report SHA-256 and exact Trivy ArtifactName/ImageID binding.

## Provenance of the Expat patch

Upstream fix: https://github.com/libexpat/libexpat/pull/1537  
Merged upstream commit: `accaab524822d6191bc2ddbeeb7f01e0a56c37fc`  
CPython source baseline: `3.13.18`  
The patch is included as `patches/cpython-3.13-expat-duplicate-attlist.patch`; it does not claim that the upstream CPython release itself contains the fix.

## Important limits

- The Trivy scan is the authoritative container vulnerability gate. The image updates Alpine base packages and removes the build-only system Python, its package-manager packages, bundled ensurepip, pip, setuptools and wheel; the scan must verify that cleanup in the actual final image. Changing the OS family is not treated as a security fix by itself.
- The build-time parser timing test is a regression guard, not a substitute for Trivy, source review, or fuzzing.
- The final image must pass the same critical/high policy without ignoring unfixed findings.
- PR runs perform the exact Trivy scan and generate the SBOM, but do not claim cryptographic attestations. Source/image/SBOM attestations run only after a successful push to `main`.
- No main merge, production database migration, secret provisioning, deployment, or live payment execution is part of this PR.
