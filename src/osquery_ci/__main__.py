"""Allow python -m osquery_ci."""

from osquery_ci.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
