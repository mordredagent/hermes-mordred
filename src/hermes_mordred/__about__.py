# Single source of truth for the hermes-mordred package version.
#
# Hatchling reads ``__version__`` from this file at build time
# (``[tool.hatch.version] path`` in pyproject.toml), so the version is NOT
# hardcoded in pyproject. This file lives INSIDE the importable package
# because the sdist only includes /src, /tests, /README.md, /pyproject.toml,
# /native, /packaging/pth (see [tool.hatch.build.targets.sdist] in
# pyproject.toml). Keeping the canonical value here is build-isolation-safe.
#
# Bump with `python tools/bump_version.py <new-version>`, which rewrites this
# file. tests/test_packaging_versions.py pins that pyproject keeps sourcing
# the version from here.
__version__ = "0.4.0a1"
