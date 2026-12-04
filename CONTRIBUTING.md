# Contributing

Thank you for helping. This project is small on purpose: one command line tool, standard library only, friendly to beginners.

## Rules that keep the project simple

1. **Standard library only** at run time. No third-party packages. Python 3.9 or newer.
2. **No scanning.** One target per run. No lists, no port ranges.
3. **Be honest.** The tool reports what a server offers to this client. Never write "quantum-safe" or "secure" in the output. Do not claim more than we can measure. Every fact in the README needs a source.
4. **Be calm and clear.** Short sentences, no idioms, no fear. "Not supported" is normal today.
5. **Two languages.** Every text lives in `src/quantum_ready_check/i18n.py` in English and German. A test checks that both have the same keys and placeholders.
6. **No tracebacks** for expected problems (host not found, timeout, refused). Show a short message and one suggestion.
7. **Limit everything you read** from the network, and never print raw network text without cleaning it (`net.clean_text`).

## Set up

```
git clone https://github.com/ATOMICMBAG/quantum-ready-check
cd quantum-ready-check
python -m pip install pytest
python -m pytest
```

The tests do not use the internet. Tests that connect to real hosts have the marker `network`; run them on purpose with `python -m pytest -m network`.

## The single-file version

`quantum_ready_check.py` in the project root is **generated**. After you change anything in `src/`, run:

```
python tools/build_single_file.py
```

A test fails if the file is out of date.

## Pull requests

- Keep changes small and say what problem they solve.
- Add or update tests. Parser changes need tests with malformed input (truncated, too long, random bytes).
- Update `CHANGELOG.md`.
- Update `README.md` and `README.de.md` when behavior changes.
