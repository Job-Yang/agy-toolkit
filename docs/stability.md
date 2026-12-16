# Stability: what can break, and what catches it

A four-byte patch has five ways to be wrong. Each one needs a different guard,
and no single guard covers the others.

---

## The five failure modes

| # | Failure | Looks like | Guard |
|---|---|---|---|
| 1 | **Structural drift** | new release moves or reshapes the code | shape-based strategies + source fingerprint |
| 2 | **Ambiguity** | several similar sites; picking one is a coin flip | uniqueness rule: 0 or 2 candidates is an error |
| 3 | **Semantic drift** | the shape still matches but no longer decides anything | behavioural acceptance + negative control |
| 4 | **Environment drift** | the check fails for reasons unrelated to the patch | baseline the unpatched build first |
| 5 | **Signing / OS** | valid-looking binary is killed at launch | re-sign, then re-inspect the output |

Modes 2 and 3 are the dangerous ones, because they produce a binary that starts,
reports the right version, verifies its signature, and is wrong.

---

## Case study 1 — ambiguity (mode 2)

The 1.5.26 function contains **two** loops with the same shape: a nine-byte
string scan ending in `r`. One builds the constant inline, one compares against a
register filled before the loop.

An early version of `branch-flip` accepted both layouts and used the wrong
register when validating the inline case, so it silently skipped the correct
site and matched the other one. Result: a patch that applied cleanly, changed
four bytes, and did nothing.

What caught it: comparing the produced binary's hash against the known-good
build. They differed, and the site offset was not the expected one.

What prevents a repeat:

- the matcher now reads the constant register from the instruction instead of
  assuming it equals the value register;
- both layouts are supported, so neither is invisible;
- `constant_layout` narrows the choice *by shape*, not by address;
- when two candidates survive, the strategy errors and prints both.

## Case study 2 — a guard in the wrong place (mode 3 adjacent)

After patching, the pipeline re-runs the strategy against its own output and
requires `already_applied`. That re-inspection also ran the source-fingerprint
check — comparing the *output's* hash against the *source's*.

The patch was correct; the re-check aborted after writing the file. A build that
had already been accepted reported failure.

What caught it: an end-to-end run, not a unit test. The unit tests exercise
matchers; only a full run exercises ordering.

Lesson: guards have a scope. "The source must be this build" is a statement
about the input, and must not be evaluated against the output.

---

## What the guards do not cover

Being explicit about this is part of the design.

- **Untested flows.** Acceptance covers the paths in the version file. Onboarding,
  plugin auth, and long-running sessions may take different branches. They are
  listed as "not verified" rather than assumed fine.
- **Non-Go binaries.** Symbol lookup uses the Go pclntab. A stripped C++ binary
  needs a different anchor and a different tool (a decompiler). This repository
  does not pretend to cover that.
- **Other architectures.** Mach-O arm64 only. x86_64 would need its own
  instruction encodings; the pipeline shape would survive, the matcher would not.
- **Server-side changes.** If the vendor moves the decision entirely to the
  server, no local patch helps. The symptom would be: every strategy refuses, or
  acceptance fails on a build that structurally matches.

---

## Generality

What is reusable:

- the pipeline (source untouched → only named bytes → re-sign → re-inspect);
- the strategies (`branch-flip`, `call-site-check`) for any Go binary on arm64;
- the acceptance runner, including `pty` checks;
- the version-file format, which is what makes a patch distributable.

What is not:

- the symbol names, offsets and expected hashes in `versions/*.json` — those are
  facts about one build;
- the specific `deny_regex` family, which is about one vendor's wording.

Adding a strategy is the intended extension point; the safety checks in
`patch.py` apply to it automatically.

---

## The honest summary

Stability here is not "the patch keeps working". It is:

> every release, the tool either reproduces the patch and proves it by
> behaviour, or it refuses loudly.

That is a weaker claim than "stable" and a much stronger one than "it worked
last time".
