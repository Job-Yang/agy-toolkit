# AGENTS.md — read this before changing anything

You are looking at a repository of **version-pinned binary patches** for one
CLI. Each supported release has its own patch, its own verification, and its own
reasoning. Nothing here is auto-updating and nothing is generic across versions.

Your job is almost always one of these three:

1. **Use an existing patch** (the version is supported) → §2
2. **Derive the patch for a new release** → §3
3. **Fix or extend the engine** → §6

Read `docs/methodology.md` before you change any strategy. Read
`docs/stability.md` before you trust a result.

---

## 1. Ground rules

- **Never guess an offset.** If a strategy cannot find a unique candidate, the
  correct outcome is "not supported yet", not a plausible-looking address.
- **Behaviour is the verdict.** A valid signature and a correct version string
  prove nothing. See `docs/acceptance.md`.
- **Never overwrite.** Sources are read-only; outputs must not exist yet.
- **One version, one file.** `versions/<ver>.json` is pinned to one build by
  `source_sha256`. Do not reuse a file across builds.
- **Do not add network or credential configuration to this repo.** Whatever
  proxy a machine needs is the operator's business, not the patch's.

---

## 2. Fast path: the version is already supported

```bash
# is their binary already patched?
binpatch verify --profile versions/<ver>.json --binary /path/to/agy

# not patched? start from the official build
binpatch patch --profile versions/<ver>.json --source /path/to/official --output ./agy
binpatch verify --profile versions/<ver>.json --binary ./agy
```

`verify` needs working network egress and whatever environment the CLI requires;
it inherits the caller's environment and configures nothing.

If `inspect`/`patch` says **source fingerprint mismatch**, they are holding a
different build than the file describes. Get the official binary for that exact
version; do not edit the fingerprint to make it fit.

---

## 3. Main job: a new release appeared

### 3.1 Try the previous version's file first

```bash
binpatch inspect --profile versions/<previous>.json --source ./new-official
```

| Output | Meaning | Go to |
|---|---|---|
| `source fingerprint mismatch` | wrong binary for that file | get the right official build |
| `needs_patch` | the shape still exists | §3.2 |
| `expected exactly 1 match, found 0` | the shape is gone | §3.3 |
| `expected exactly 1 match, found 2 (...)` | several similar sites | narrow with `constant_layout` |

### 3.2 It still matches

Copy the previous file, update `version` and `source_sha256`, run
`binpatch inspect` again and **compare the reported sites with `expected_patch`**.
If they differ, the shape matched somewhere else — treat it as §3.3.

### 3.3 The shape is gone

Do not hunt for an offset. Read `docs/adapting-a-new-version.md` and follow it:

1. compare function size between versions — a large jump means it was rewritten;
2. look at the **callers** — a decision has to be consumed by someone;
3. the stable anchor is usually `BL` + `CBNZ x0` + *success path reloads the
   return register*. That reload is the safety proof; without it, stop.

Then choose a strategy:

| Situation | Strategy |
|---|---|
| the callee still decides, shape intact | `branch-flip` |
| the callee was rewritten, callers still test its error | `call-site-check` |
| neither | stop, record it, keep the old version |

### 3.4 Record it

Write `versions/<new>.json` (schema in §4) **and** `docs/versions/<new>.md`
explaining what changed and why the patch looks like it does. Then add a row to
the table in `README.md`.

Finally: run the same `verify` against the **unpatched** binary. It must fail.
If it passes, your checks are not measuring the patch.

---

## 4. Version file schema

```json
{
  "app": "agy",
  "version": "1.5.31",
  "platform": "darwin-arm64",
  "source_sha256": "<sha256 of the official binary you validated against>",
  "strategy": "call-site-check",
  "params": { "function": "authclient.checkFreeTierEligibility" },
  "expected_patch": {
    "sites": [{ "offset": "0x2a256cc", "before": "0xb5001720", "after": "0xd503201f" }],
    "changed_bytes": 8
  },
  "verify": {
    "deny_regex": "not eligible|not currently available|...",
    "checks": [
      { "id": "version", "run": ["{bin}", "--version"], "expect_regex": "1\\.5\\.31" },
      { "id": "quota",   "run": ["{bin}", "usage"],     "expect_contains": "Limit" },
      { "id": "model",   "pty": ["-i", "..."], "expect_contains": "...", "timeout": 90 }
    ]
  }
}
```

- `source_sha256` and `expected_patch` are **enforced**, not documentation. A
  stale file fails loudly; that is the point.
- `deny_regex` covers the whole family of restriction notices, not just region.
- Use `pty` for anything that only produces output interactively.

---

## 5. When something looks wrong

| Symptom | Likely cause | Do |
|---|---|---|
| binary starts, version right, behaviour unchanged | patched the wrong branch | check `expected_patch`; see the two-loop case in `docs/versions/1.5.26.md` |
| `found 2` candidates | several similar loops | narrow by `constant_layout`, never by address |
| process killed at launch (137) | ad-hoc *linker-signed* binary | `codesign --force --sign -` |
| verify passes on patched **and** unpatched | checks are not discriminating | fix the checks first |
| a mode hangs on the unpatched baseline too | environment, not the patch | verify the path users actually take |

---

## 6. Changing the engine

- A strategy must: fail closed, name every byte it changes, justify why the
  change is safe, and find exactly one candidate.
- Add a strategy by implementing `inspect(macho, params) -> Finding` and
  registering it in `binpatch/strategies/__init__.py`. The safety checks in
  `binpatch/patch.py` then apply automatically.
- Tests are stdlib `unittest`, no fixtures needed for the matcher tests:
  `python3 -m unittest discover -s tests`. Keep it that way — the matcher tests
  encode the instruction shapes and would have caught the bugs in
  `docs/stability.md`.
- Python 3.9+ and standard library only. `codesign` is macOS-only; the analysis
  layer is platform-independent.

---

## 7. Map

| File | Why you would open it |
|---|---|
| `docs/background.md` | why a patch alone fixes nothing; the four network layers |
| `docs/methodology.md` | what makes a patch provable |
| `docs/acceptance.md` | what "it works" means |
| `docs/upgrade-and-rollback.md` | when to upgrade, how to go back |
| `docs/stability.md` | five failure modes and the two bugs that shaped the design |
| `docs/adapting-a-new-version.md` | the step-by-step for a new release |
| `docs/versions/*.md` | per-release reasoning |
| `versions/*.json` | the actual patches |
| `tools/google-clean-kit.sh` | the other four layers (network, location, profiles) |
