#!/usr/bin/env python3
"""Compare JA4 TLS client fingerprints when your sensors are reached by IP address.

A published JA4 is usually recorded against a host NAME. A client that connects to a bare
IP address sends no server_name extension, so the same client produces a different JA4:

    recorded against a name:   t13d1311h2_f57a46bbacb6_e7c285222651
    seen on an IP-addressed    t13i1310h2_f57a46bbacb6_e7c285222651
    sensor:                       ^  ^^
                                  |  one extension fewer
                                  SNI flag: d (domain) -> i (IP)

ALPN (the two characters before the first underscore) also varies with client settings.
The key below keeps what does not move: protocol, TLS version, cipher COUNT, the cipher
hash and the extension hash (JA4's extension hash already leaves SNI and ALPN out).

Usage:
    python ja4_key.py t13i1310h2_f57a46bbacb6_e7c285222651
    python ja4_key.py --table fingerprints.csv     # any CSV with "stack" and "ja4" columns

The second form prints one "key<TAB>stack" line per distinct key, which is the lookup
table to join your own stored JA4 values against.
"""
import csv
import re
import sys

_JA4 = re.compile(r"^([a-z0-9]{10})_([0-9a-f]{12})_([0-9a-f]{12})$")


def ja4_key(ja4):
    """Return the comparison key, or None when the value is not a well-formed JA4."""
    m = _JA4.match(ja4 or "")
    if not m:
        return None
    a, ciphers, extensions = m.groups()
    # a = protocol(1) + version(2) + sni(1) + cipher count(2) + extension count(2) + alpn(2)
    return f"{a[0:3]}{a[4:6]}_{ciphers}_{extensions}"


def main(argv):
    if len(argv) == 3 and argv[1] == "--table":
        seen = {}
        with open(argv[2], newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                key = ja4_key(row.get("ja4", "").strip())
                if key:
                    seen.setdefault(key, set()).add(row.get("stack", "").strip())
        for key in sorted(seen):
            print(f"{key}\t{'/'.join(sorted(seen[key]))}")
        return 0
    if len(argv) == 2:
        key = ja4_key(argv[1])
        if key is None:
            print("not a JA4", file=sys.stderr)
            return 1
        print(key)
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
