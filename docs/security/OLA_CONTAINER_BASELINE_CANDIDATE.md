# OLA container security baseline — candidate

**Branch:** `security/ola-alpine-python-expat-trivy-20261203`  
**Status:** Draft candidate. It is not a production image until the exact PR image passes the blocking Trivy scan and attestations.

## Changes in this candidate

- Replace the Debian 13.8 system-Python image with a minimal Alpine 3.24 build; upgrade the base repository packages before installing build/runtime dependencies and verify no system Python toolchain remains in the final image.
- Build CPython 3.13.18 from the official source archive after verifying the pinned SHA-256 checksum and detached OpenPGP signature. The release key is restricted to the independently pinned full fingerprint `7169605F62C751356D054A26A821E680E5FA6305` (Thomas Wouters, `thomas@python.org`); the build obtains it from `keys.openpgp.org`, checks the full fingerprint, then verifies `Python-3.13.18.tar.xz.asc` against the exact archive.
- Apply two upstream libexpat security fixes to CPython's bundled `Modules/expat/xmlparse.c` using fail-closed, exact-block source transformations:
  - PR #1537 / CVE-2026-137992: duplicate attribute-name detection also covers valueless `#IMPLIED` / `#REQUIRED` declarations.
  - PR #1535 / CVE-2026-141595: `storeAtts()` iterates only value-bearing default attributes, avoiding a per-element scan of all valueless declarations; the patch also updates DTD copy/reset/destroy ownership for the new index.
- Run two parser regression checks during the image build: duplicate-ATTLIST scaling (40k/80k) and valueless-default scaling (500 declarations × 5k tags versus 1k × 10k tags), including omitted and explicitly supplied `#IMPLIED` attributes, tokenized-value normalization, duplicate explicit attributes, interleaved defaults and DTD-copy behavior.
- Pin `cryptography==51.0.0` directly in runtime requirements.
- Put a blocking Trivy scan (CRITICAL,HIGH, fixed and unfixed) on the exact exported `ola-release-image.tar`, generate SPDX SBOM, create attestations on `main` pushes only, independently verify them, and record the archive SHA-256, Trivy report SHA-256 and exact Trivy ArtifactName/ImageID binding.
- Record Docker Engine `ImageInspect.Id` as `release_image_id`, together with the Engine version and `docker info` image-store metadata. Treat `.Id` as an image-store-specific identifier: with Docker Engine 29+ and the containerd image store it can represent the image target descriptor (manifest or index), while the legacy image store historically used the config digest. Do not assume it equals the archive config digest.
- The authoritative `release_image_config_digest` is recomputed from the config blob inside the exact exported `ola-release-image.tar`; the Trivy report's `Metadata.ImageID` must match that digest. This is the image identity binding used by the security gate.
- Image-store references: [Docker containerd image store](https://docs.docker.com/engine/storage/containerd/) and [Moby discussion of image ID differences](https://github.com/moby/moby/discussions/53307).

## Provenance of the Expat backports

- PR #1537 / CVE-2026-137992: https://github.com/libexpat/libexpat/pull/1537
  Upstream fix commit: `accaab524822d6191bc2ddbeeb7f01e0a56c37fc`
  Upstream merge commit: `ae1ada35c87169f48202ac37b007c27c92cc5a61`
  Candidate patch: `patches/cpython-3.13-expat-duplicate-attlist.patch`.

- PR #1535 / CVE-2026-141595: https://github.com/libexpat/libexpat/pull/1535
  Upstream implementation commit: `8c34d95953889670ac0e43e15a5e7f924e70bd2d`
  Upstream merge commit: `d6febd894fd9e1df62af203d16bd478f7e7e50b4`
  Candidate backport: `scripts/apply_expat_valueless_default_patch.py`.

CPython source baseline: `3.13.18`. The original CPython release provides both OpenPGP and Sigstore verification materials; this candidate enforces the OpenPGP signature and pinned SHA-256 before extraction. Neither upstream Expat fix is claimed to be present in that original CPython release; both are applied and regression-tested during the candidate image build.

## Important limits

- The Trivy scan is the authoritative container vulnerability gate. The image updates Alpine base packages and removes the build-only system Python, its package-manager packages, bundled ensurepip, pip, setuptools and wheel; the scan must verify that cleanup in the actual final image. Changing the OS family is not treated as a security fix by itself.
- Trivy may not identify vulnerabilities in vendored source code; the two Expat backports therefore have source-bound build steps and independent parser regression checks. Timing tests are regression guards, not substitutes for upstream code review or fuzzing.
- The final image must pass the same critical/high policy without ignoring unfixed findings.
- PR runs perform the exact Trivy scan and generate the SBOM, but do not claim cryptographic attestations. Source/image/SBOM attestations run only after a successful push to `main`.
- No main merge, production database migration, secret provisioning, deployment, or live payment execution is part of this PR.
