"""Allow running the package with `python3 -m enumkit`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
