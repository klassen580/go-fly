#!/usr/bin/env python3
"""Bump Go Fly's version before a merge to main: updates APP_VER in index.html and /version.json together.
Usage: python3 tools/bump_version.py            # 2.0 -> 2.1
       python3 tools/bump_version.py 3.0        # set explicitly
Open copies of the app compare their APP_VER with /version.json and flash "Update" when they differ."""
import json, pathlib, re, sys
root = pathlib.Path(__file__).resolve().parent.parent
html = root / 'index.html'
s = html.read_text()
m = re.search(r"const APP_VER='([\w.\-]+)';", s)
if not m: sys.exit('APP_VER not found in index.html')
cur = m.group(1)
if len(sys.argv) > 1: new = sys.argv[1]
else:
    major, _, minor = cur.partition('.')
    new = f"{major}.{int(minor or 0) + 1}"
if not re.fullmatch(r'[\w.\-]{1,20}', new): sys.exit('bad version')
html.write_text(s.replace(m.group(0), f"const APP_VER='{new}';", 1))
(root / 'version.json').write_text(json.dumps({'v': new}) + '\n')
print(f'{cur} -> {new}')
