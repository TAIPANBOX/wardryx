#!/usr/bin/env bash
# Enforces invariant 58 of CLAUDE.md: CLAUDE.md lists every invariant by number
# and title, the text of each is docs/invariants/<number>.md, and CLAUDE.md stays
# small enough to be read whole at the start of every session.
#
# WHY
#
# CLAUDE.md is loaded before the first word of every session. It had grown to 169 KB,
# because each new rule was written into it whole, and nothing measured it.
#
# WHAT IS CHECKED
#
#   1. docs/invariants/<n>.md opens with "<n>. **Title**", its own number;
#   2. the "## Invariants" section of CLAUDE.md lists each of them once, under an
#      area, with the same title, and lists nothing that has no file;
#   3. a tracked file that cites "CLAUDE.md invariant <n>" cites one that exists
#      (a citation of estate-gates' own CLAUDE.md is about another repository);
#   4. CLAUDE.md is at most LIMIT bytes. The slack is printed on success.
#
# Titles are compared with runs of white space folded, so a title may wrap in its
# file. It does not judge whether an area fits or whether a text is good.

set -uo pipefail
cd "$(git rev-parse --show-toplevel)" || exit 1

git ls-files -z | python3 -c '
import re, sys
from pathlib import Path

LIMIT = 40000

def fold(s):
    return " ".join(s.split())

problems = []
texts = {}
folder = Path("docs/invariants")
for path in sorted(folder.glob("*.md")) if folder.is_dir() else []:
    if not path.stem.isdigit():
        continue
    n = int(path.stem)
    m = re.match(r"(\d+)\. \*\*(.+?)\*\*", path.read_text(encoding="utf-8"), re.S)
    if not m or int(m[1]) != n:
        problems.append("%s does not open with \"%d. **Title**\"" % (path, n))
        continue
    texts[n] = fold(m[2])

claude = Path("CLAUDE.md").read_text(encoding="utf-8") if Path("CLAUDE.md").is_file() else ""
section = re.search(r"(?ms)^## Invariants\n(.*?)(?=^## |\Z)", claude)
listed = {}
area = None
for line in (section[1] if section else "").split("\n"):
    if line.startswith("### "):
        area = line[4:]
    m = re.match(r"- (\d+) (.+)", line)
    if not m:
        continue
    n = int(m[1])
    if n in listed:
        problems.append("CLAUDE.md lists invariant %d twice" % n)
    if area is None:
        problems.append("CLAUDE.md lists invariant %d under no area" % n)
    listed[n] = fold(m[2])

if not texts or not listed:
    print("FAIL: %d invariant file(s) and %d line(s) in the list of CLAUDE.md, so this check measured nothing."
          % (len(texts), len(listed)))
    sys.exit(1)

for n in sorted(set(texts) - set(listed)):
    problems.append("docs/invariants/%d.md is not listed; add under its area in CLAUDE.md:\n        - %d %s" % (n, n, texts[n]))
for n in sorted(set(listed) - set(texts)):
    problems.append("CLAUDE.md lists invariant %d and docs/invariants/%d.md does not hold it" % (n, n))
for n in sorted(set(listed) & set(texts)):
    if listed[n] != texts[n]:
        problems.append("the title of invariant %d differs:\n        CLAUDE.md: %s\n        its file:  %s" % (n, listed[n], texts[n]))

cite = re.compile(r"(?<!estate-gates )CLAUDE\.md,? \(?invariants? (\d+)(?:(?:,| and|, and) (\d+))?")
cited = 0
for name in sys.stdin.buffer.read().decode("utf-8", "replace").split("\0"):
    try:
        raw = open(name, "rb").read() if name else b""
    except OSError:
        continue
    if b"CLAUDE.md" not in raw or b"\0" in raw[:8000]:
        continue
    for i, line in enumerate(raw.decode("utf-8", "replace").split("\n"), 1):
        for m in cite.finditer(line):
            for g in m.groups():
                if g is None:
                    continue
                cited += 1
                if int(g) not in texts:
                    problems.append("%s:%d cites CLAUDE.md invariant %s, which does not exist" % (name, i, g))

size = len(claude.encode("utf-8"))
if size > LIMIT:
    problems.append("CLAUDE.md is %d bytes, %d over its ceiling of %d; the text of a rule belongs in docs/invariants/"
                    % (size, size - LIMIT, LIMIT))

for p in problems:
    print("FAIL  " + p)
if problems:
    print("\n%d problem(s) between CLAUDE.md and docs/invariants/ (CLAUDE.md invariant 58)." % len(problems))
    sys.exit(1)
print("OK: %d invariants, each listed once with its own title; %d citations lead to one; CLAUDE.md is %d bytes, %d to spare."
      % (len(texts), cited, size, LIMIT - size))
'
