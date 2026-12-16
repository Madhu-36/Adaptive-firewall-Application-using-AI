# Contributing Guidelines

Thank you for contributing to the **Next-Generation Adaptive Firewall** project!

## Development Workflow

1. Fork or branch from `main` using a descriptive branch name (e.g., `fix/port-validation` or `feat/prometheus-metrics`).
2. Create a Python 3.10+ environment and install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
3. Make focused, minimal changes following the style rules in `.flake8`, `.isort.cfg`, and `pyproject.toml` (max line length `100`, UTF-8, 4-space indentation).
4. Add or update unit tests in `tests/test_firewall.py` covering new behavior and edge cases.
5. Verify before opening a pull request:
   ```bash
   python -m compileall -q .
   pytest tests/ -v
   ```

## Commit Style

Use Conventional Commits prefixes (`feat(...)`, `fix(...)`, `docs(...)`, `build(...)`, `test(...)`, `chore(...)`) with concise imperative descriptions.
