# binpatch

**Version-pinned binary patching with proofs instead of guesses.**

Patching a binary is easy. Patching it *safely* — so that you can prove which
bytes changed, why that is correct, that the result still runs, and that you can
go back — is the hard part. This is a small, dependency-free framework for that
second problem.

```bash
python3 -m binpatch inspect --profile profiles/example-call-site.json --source ./demo
python3 -m binpatch patch   --profile profiles/example-call-site.json --source ./demo --output ./demo.patched
python3 -m binpatch verify  --profile profiles/example-call-site.json --binary ./demo.patched
```

No `pip install` of anything. Python 3.9+ standard library only. `codesign` is
used for the re-signing step on macOS.

---

## Why this exists

Every release moves code. A patch expressed as "the branch at 0x20152c0" breaks
the moment the compiler reorders a basic block, and the failure mode is silent:
you get a binary that still starts, still reports the right version, and is
quietly wrong.

So the unit of work here is not an offset, it is a **strategy plus a proof**:

- a strategy locates its target by *shape* (instruction pattern, symbol name,
  call graph position), not by a hard-coded address;
- it must find exactly one candidate, or it refuses;
- it returns the exact words it wants changed, and why;
- the framework applies only those words, re-signs, then **re-runs the strategy
  against its own output** and requires `already_applied`.

If any of that fails, you get an error instead of a plausible-looking binary.

---

## Design

```
binpatch/
├── macho.py                    # Mach-O: sections, __text, addr<->offset
├── gosym.py                    # Go pclntab: exact function boundaries
├── isa.py                      # the handful of AArch64 shapes we match
├── strategies/
│   ├── base.py                 # Strategy / Finding / Site
│   ├── branch_flip.py          # flip a length-check branch in a string scan
│   └── call_site_check.py      # NOP the error check at a callee's call sites
├── patch.py                    # invariants, apply, re-sign, re-verify
├── verify.py                   # profile-driven acceptance checks
└── cli.py
```

### Strategies

| Name | Anchor | Change | Use when |
|---|---|---|---|
| `branch-flip` | inside a function: `CMP #n` → branch → string constant → 9th byte compare | `b.ne` → `b` (4 bytes) | the callee is stable |
| `call-site-check` | at every `BL` to a function: `BL` → `CBNZ/CBZ x0` | `CBNZ` → `NOP` (4 bytes each) | the callee keeps being rewritten |

`call-site-check` additionally requires that the instruction after the error
branch **reloads the return register** from the stack. That is what makes
skipping the branch provably safe: the success path no longer depends on the
value that was returned. If that shape is not there, the strategy refuses.

### Adding a strategy

Implement `inspect(macho, params) -> Finding` and register it in
`binpatch/strategies/__init__.py`. See `docs/methodology.md` for the rules a
strategy must follow (fail closed, unique candidate, minimal bytes).

---

## Profiles

Everything application-specific lives in JSON, so the code stays generic:

```json
{
  "strategy": "call-site-check",
  "params": { "function": "demo/internal/auth.checkTier" },
  "verify": {
    "deny_regex": "not eligible|not available|unsupported",
    "checks": [
      { "id": "version", "run": ["{bin}", "--version"], "expect_regex": "\\d+\\.\\d+\\.\\d+" },
      { "id": "quota",   "run": ["{bin}", "usage"],     "expect_contains": "Limit" },
      { "id": "model",   "pty": ["-i", "Reply with: ready"], "expect_contains": "ready", "timeout": 90 }
    ]
  }
}
```

See `profiles/` for both strategies.

Check keys: `run` (argv list), `pty` (argv for a pseudo-terminal run),
`expect_exit`, `expect_contains`, `expect_regex`, `deny_regex`, `timeout`,
`label`. `{bin}` expands to the binary under test.

### Why `pty`

Some CLIs only produce output on the interactive path; their batch/print mode
may stall behind a streaming layer. `pty` runs the command under `script(1)` and
polls the transcript, so you can verify the real user-visible behaviour instead
of a mode you do not actually use.

---

## Acceptance, not vibes

A patch is accepted only when **behaviour** passes:

1. the binary starts and reports the expected version;
2. the positive checks pass (the thing you need actually works);
3. **no** check output matches `deny_regex`.

Signature validity, version strings and "the bytes changed" are supporting
evidence, never the verdict. A patch that produces a correctly signed binary
which still shows the old restriction is a failed patch.

`verify` exits non-zero on any failure, so it drops straight into CI.

---

## Safety invariants

Enforced in `patch.py`, for every strategy:

- the source is never written to;
- an existing output file is never overwritten;
- only the words named by the strategy may change (verified by bulk span
  comparison, fast on multi-hundred-MB images);
- the source hash is identical before and after;
- after signing, the strategy is re-run against the output and must report
  `already_applied`.

---

## Scope and intent

This is a maintenance tool: version-pinned hotfixes, compatibility shims,
keeping an old build alive, and reproducible security research on software you
are allowed to analyse.

It is **not** a cracking toolkit. A profile is a description of a specific,
reviewed change to a specific build — it is not portable to someone else's
target and it should not be. If you publish a profile, you are publishing a
recipe for that exact binary; think about whether that is yours to publish.

Use it on software you own, have licensed, or are authorised to test. Bypassing
a vendor's access or eligibility controls may violate their terms and local law,
regardless of how the tool is built.

---

## Status

Early. Two strategies, macOS re-signing, no test fixtures yet (a synthetic
Mach-O fixture is the next thing to add). The analysis layer is
platform-independent; only `patch` needs macOS.

## License

MIT
