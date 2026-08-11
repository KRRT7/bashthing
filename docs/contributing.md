# Contributing

## Setup and validation

```bash
uv sync --group dev
uv run ruff check .
uv run mypy src
uv run pytest
```

CI runs the same checks on Linux and macOS. Keep subprocess-dependent tests deterministic by mocking the operating-system boundary; reserve privileged live tracing for explicitly marked integration tests.

## Design conventions

- Represent events with the typed records in `bashthing.api.v0.models`
- Keep parsing and process launch details inside backends.
- Return structured analysis results before formatting them for the terminal.
- Every opened descriptor, process, connection, temporary file, and temporary directory must have an exception-safe owner.
- Increment the database schema version when stored data changes.
- Document intentional API and CLI changes.

## Real tracer tests

Tests that invoke installed OS tracers are opt-in because they may require elevated permissions:

```bash
BASHTHING_PROFILE_INTEGRATION=1 uv run pytest -m integration --no-cov tests/test_platform_integration.py
```

Run these in an isolated development environment. The suite skips individual backends that are unavailable or lack the required permissions.
Coverage is disabled for this subset because the normal 100% gate measures the complete unit suite. Run `uv run pytest` separately to enforce coverage.

## Distribution builds

`uv build` creates the wheel and source distribution. The release-build workflow validates and stores those files as GitHub Actions artifacts; it deliberately does not publish them.
