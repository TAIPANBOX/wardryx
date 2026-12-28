# Decisions that have no gate yet

Moved from `CLAUDE.md` on 2026-12-28, word for word.

This list is debt, and it is here to stay visible rather than to be tidy.

**Held by this file alone: invariant 8. Invariant 7 is half held.**

**A correction worth keeping, because it is the mirror of the usual mistake.**
This section previously said invariants 4, 5 and 6 were held by prose alone and
were "the strongest candidates for a test that must fail first". That was wrong:
all three are among the best-tested things in this repository. Invariant 5 alone
has five tests, including atomicity and race safety against both store backends.

The cause is worth naming. The invariants were derived by reading the code and
its comments, and the test suite was never opened. A marker set from assumption
is wrong in whichever direction the assumption ran, and the harm of the direction
that ran here is quieter: an invariant labelled weaker than reality hides real
coverage and sends the next person to write a test that already exists.

**Set a marker from evidence, both ways.** Before writing `(not enforced)`, grep
the suite for the property. Before writing `(test: ...)`, open the test and
check it asserts what the invariant claims.

Invariant 8 is mechanically checkable, by asserting no local type duplicates a
shared one, but there are no duplicates today and the check is only worth
writing if one ever appears.
