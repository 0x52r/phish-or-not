#!/usr/bin/env python3
"""Refresh the pinned Public Suffix List snapshot (PHISH-004).

Downloads only from https://publicsuffix.org/list/public_suffix_list.dat
(as the list itself requests), rewrites public_suffix_list.dat and the
version/commit/SHA-256 metadata in public_suffix_list.json. Review the
diff and run the test suites before committing an update.
"""

import hashlib
import json
import os
import re
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
URL = "https://publicsuffix.org/list/public_suffix_list.dat"


def main() -> int:
    with urllib.request.urlopen(URL, timeout=30) as resp:
        data = resp.read()
    text = data.decode("utf-8")
    version = re.search(r"^// VERSION: (.+)$", text, re.M).group(1).strip()
    commit = re.search(r"^// COMMIT: (.+)$", text, re.M).group(1).strip()
    with open(os.path.join(ROOT, "public_suffix_list.dat"), "wb") as fh:
        fh.write(data)
    meta = {
        "source": URL,
        "version": version,
        "commit": commit,
        "sha256": hashlib.sha256(data).hexdigest(),
        "license": "MPL-2.0",
        "private_section": "included (hosted subdomains are registrable domains)",
        "update": "python3 tools/update_public_suffix_list.py",
    }
    with open(os.path.join(ROOT, "public_suffix_list.json"), "w") as fh:
        json.dump(meta, fh, indent=2)
        fh.write("\n")
    print(f"PSL {version} ({commit[:12]}) sha256={meta['sha256'][:16]}…")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
