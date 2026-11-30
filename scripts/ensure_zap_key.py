"""Add a random ZAP_API_KEY to .env if it doesn't have one yet (run by `make up` / `make lab`).

The key stays in .env, which is never committed, so every clone gets its own.
"""

import re
import secrets
from pathlib import Path

ENV_FILE = Path(".env")


def main() -> None:
    text = ENV_FILE.read_text() if ENV_FILE.exists() else ""
    if re.search(r"^ZAP_API_KEY=\S+", text, flags=re.MULTILINE):
        return
    separator = "" if text.endswith("\n") or not text else "\n"
    with ENV_FILE.open("a") as env:
        env.write(f"{separator}ZAP_API_KEY={secrets.token_hex(24)}\n")
    print("Added a random ZAP_API_KEY to .env")


if __name__ == "__main__":
    main()
