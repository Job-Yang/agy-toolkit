# agy-toolkit

Patches and tooling for **agy (Antigravity CLI)** — one pinned patch per release,
plus the engine and the process that produce them.

Every version is independent. A patch for 1.5.26 and a patch for 1.5.31 are
different artifacts; neither overwrites the other, and you can switch between
them instantly.

```bash
# 1. take your own official binary (you supply it; this repo ships no binaries)
# 2. patch it with the profile for that exact build
binpatch patch --profile versions/1.5.31.json --source ./antigravity --output ./antigravity.patched

# 3. prove it works
binpatch verify --profile versions/1.5.31.json --binary ./antigravity.patched
```

The source fingerprint is checked first, so a profile can only ever be applied to
the build it was written for.

---

## Supported versions

| Version | Strategy | Change | Status |
|---|---|---|---|
| 1.5.26 | `branch-flip` | 4 bytes @ `0x20152c0` | verified |
| 1.5.31 | `call-site-check` | 8 bytes @ `0x2a256cc`, `0x2a1cc3c` | verified |

Each `versions/<ver>.json` contains the strategy, parameters, the expected
source hash, the expected patch sites, and the acceptance checks.

### Why two strategies

`1.5.26` gates inside `authclient.checkFreeTierEligibility`: the function scans a
list for a nine-byte token, and flipping the length-check branch means the token
can never match.

`1.5.31` rewrote that function (768 B → 1648 B). The branch flip still applies
syntactically but no longer changes behaviour, because the decision moved. The
stable anchor is now the **call site**: `BL` followed by `CBNZ x0` on the error
interface, where the success path immediately reloads the return register.

That is the general lesson recorded in `docs/methodology.md`: when a callee is
rewritten, anchor on the caller.

---

## The engine

`binpatch/` is a small, dependency-free Mach-O patching engine. It is reusable
outside agy; agy is simply its first consumer.

```
binpatch/
├── macho.py                    # sections, __text, addr<->offset
├── gosym.py                    # Go pclntab: exact function boundaries
├── isa.py                      # the handful of AArch64 shapes we match
├── strategies/
│   ├── branch_flip.py          # flip a length-check branch in a string scan
│   └── call_site_check.py      # NOP the error check at a callee's call sites
├── patch.py                    # invariants, apply, re-sign, re-verify
├── verify.py                   # profile-driven acceptance checks
└── cli.py
```

Python 3.9+, standard library only. `codesign` is used for re-signing (macOS).

### Commands

```bash
binpatch inspect --profile versions/1.5.31.json --source ./antigravity   # report only
binpatch patch   --profile versions/1.5.31.json --source ./antigravity --output ./out
binpatch verify  --profile versions/1.5.31.json --binary ./out
```

`inspect` writes nothing. `patch` refuses to overwrite an existing output.

---

## Safety invariants

Enforced for every strategy, on every run:

- the source is never written to, and its hash is unchanged afterwards;
- an existing output file is never overwritten;
- only the words named by the strategy change (bulk span comparison);
- the output is re-signed and then **re-inspected with the same strategy**,
  which must report `already_applied`;
- the profile's `source_sha256` must match the input.

A strategy must find exactly one candidate. Zero means "not here"; two means
"this build is not what I think it is" — both are errors, never guesses.

---

## Acceptance is behavioural

`binpatch verify` runs the checks in the version file and exits non-zero on any
failure, so it drops into CI.

The verdict never comes from "the bytes changed" or "the signature is valid".
Those are supporting evidence. A patch that produces a correctly signed binary
which still shows the old restriction is a **failed** patch.

Checks come in two kinds:

- **positive** — the capability actually works (quota returns real numbers,
  models list, an interactive turn returns a real answer);
- **negative** — no output matches `deny_regex` (region, eligibility, unsupported
  service, …).

And they must be *discriminating*: run the same checks against the unpatched
build and confirm they fail. A suite that passes on both proves nothing.

### Why `pty`

Some CLIs only produce output on the interactive path; their batch mode can stall
for reasons unrelated to the patch. `pty` checks drive the command under
`script(1)` and poll the transcript, so verification exercises the path users
actually take.

---

## Adding a new version

1. Read `docs/methodology.md`.
2. Get the official binary for the new release.
3. `binpatch inspect` with the previous version's profile; if it refuses, the
   shape changed — read `docs/adapting-a-new-version.md`.
4. Write `versions/<new>.json` with the source hash and expected sites.
5. `binpatch patch` then `binpatch verify`; run the same verify against the
   unpatched binary and confirm it fails.
6. Add a row to the table above.

---

## Scope and intent

This is a maintenance toolkit for a CLI you run yourself: keep a working build
on a machine where the vendor's availability check says no, and keep the change
auditable and reversible.

Use it on software you own, have licensed, or are authorised to test. Bypassing
a vendor's access or eligibility controls may violate their terms of service and
local law regardless of how the patch is produced. The version files here
describe exact, reviewed changes to exact builds — they are not a general recipe
and should not be presented as one.

## License

MIT
