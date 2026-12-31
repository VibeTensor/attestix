# Python release procedure

Assignee: Release maintainer
Status: Required gates for the next release
Priority: High
Due: Before publishing

1. Merge the reviewed release PR only after the full test matrix, security checks,
   documentation builds and package installation check pass. Confirm the intended
   version in `pyproject.toml`, `attestix/__init__.py` and `server.json` agrees.
2. Check that the version is absent on PyPI. Never reuse a published version for
   different bytes. Python 0.7.0 is already published. A release that needs a new attestix-core
   needs that core on PyPI first (`core-vX.Y.Z`, below), then a PR that re-locks
   `attestix-core` with its hashes in `requirements-ci.txt`, `requirements-runtime.txt`
   and `.github/requirements/langchain-*.txt`; `release_guard.py source` refuses a
   tag whose locks pin a core outside the release's range.
3. Create the matching stable tag, such as `v0.5.0`, on the reviewed main commit
   and publish its GitHub release. Before tagging, replace the release-date
   token (the placeholder `release_guard.py` names) in the changelog headings (`CHANGELOG.md`, `docs/changelog.md`,
   the generated website changelog) with the date; `release_guard.py source`
   refuses a tag while it is left anywhere in the tree. A recovery dispatch of `Publish to PyPI` must
   run from main and supply that existing `release_tag`.
4. The publisher checks tag ancestry, metadata and registry absence, then builds
   with hash-locked tools and validates exactly one wheel and source distribution.
   It uploads through PyPI Trusted Publishing only (trusted publisher:
   VibeTensor/attestix, workflow publish.yml, environment pypi), so PyPI keeps
   PEP 740 attestations for every file; no API token is used. Do not put
   credentials in source or workflow inputs. The publisher also records signed
   build provenance on GitHub, which does not depend on the PyPI authentication.
5. Require the post-publication job to match registry and downloaded SHA-256
   hashes against the validated artifacts, then pass an installed-wheel smoke
   test outside the checkout. If publishing partially succeeds, inspect registry
   files before any retry; duplicate files deliberately fail rather than skip.
6. Confirm the successful publisher triggers the SBOM workflow using the exact
   upstream run metadata and selected tag commit. Release events attach the SBOM
   to that release; manual publisher dispatches retain workflow artifacts and
   skip attachment. Existing release evidence is never overwritten automatically.
7. Dispatch `Publish to MCP Registry` from main only after the exact Python
   release is available, non-yanked and has the expected compatibility metadata.
   The workflow retains its existing GitHub OIDC authentication.

## attestix-core

`Publish attestix-core to PyPI` (`publish-core.yml`) runs on a `core-v*` tag. If
an upload stops part way, dispatch it again with `core_tag` and `recover_run_id`,
the numeric id of the failed run: it uploads only the files that run built and
checks the hashes of those already on PyPI. Recovery works only while that run's
artifacts are kept: 30 days (`retention-days` in the workflow).
After that, yank the partial release and publish the next patch version.

Notes: SDK and offline-verifier releases have independent version schedules.
Package publication does not establish legal compliance or production readiness.
