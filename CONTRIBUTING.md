# Contributing to SlopGuard

Thank you for your interest in contributing to **SlopGuard**!

## Development Workflow

1. Fork the repository and create a feature branch from `main`:
   ```bash
   git checkout -b feat/your-feature-name
   ```
2. Install in editable mode (Python 3.10+):
   ```bash
   pip install -e .
   ```
3. Run unit tests:
   ```bash
   python -m unittest discover -s tests -v
   ```
4. Submit a Pull Request with a clear description of your change.

## Good Ways to Contribute

- **Add a new Extractor** in `src/slopguard/extractors/` (e.g., `package.json`, `Cargo.toml`, `go.mod`, Markdown links).
- **Add a new Verifier** in `src/slopguard/verifiers/` (e.g., npm Registry, crates.io, CrossRef/arXiv).
- **Improve Slopsquatting heuristics** or expand `src/slopguard/data/popular_pypi.py`.
- **Improve documentation & tests**.

## Code Style

- Keep core runtime dependencies minimal (prefer the Python standard library).
- Write clear type annotations and docstrings for public functions and classes.
- Every new feature or bug fix should include unit tests (mocking external network calls so tests stay fast and deterministic).
