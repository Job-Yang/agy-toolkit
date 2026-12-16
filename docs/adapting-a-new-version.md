# Adapting a new version

A checklist for the day a new release lands. It is written to be followed in
order, and every step has a stopping condition.

---

## 0. Decide whether to upgrade at all

Read the changelog first. A patch is maintenance cost; only pay it if the release
fixes something you actually hit (long-session bugs, credential handling, proxy
resolution, security fixes).

If nothing matters, stay on the current version. That is a valid outcome, not a
failure.

---

## 1. Check whether the old profile still fits

```bash
binpatch inspect --profile versions/<current>.json --source ./new-binary
```

Three outcomes:

| Result | Meaning | Next |
|---|---|---|
| `source fingerprint mismatch` | you are not holding the build the profile was written for | get the right binary |
| `needs_patch` | shape found | step 2 |
| `expected exactly 1 match, found 0` | the shape is gone | step 3 |

If it reports **more than one** candidate, the function now contains several
similar loops. Narrow with `constant_layout` (`inline` / `hoisted`) rather than
adding an address.

---

## 2. Patch and verify

```bash
binpatch patch  --profile versions/<new>.json --source ./new-binary --output ./out
binpatch verify --profile versions/<new>.json --binary ./out
```

Then the part people skip: **run the same verify against the unpatched binary.**
It must fail. If both pass, your checks are not measuring the patch.

Update `versions/<new>.json` with the real `source_sha256` and the observed
sites before committing.

---

## 3. When the shape is gone

Do not hunt for a new offset. Ask what the code is *for*, and find a more stable
place to express the same decision.

### 3a. Measure the change

Compare the function's size between versions. A jump (say 768 B → 1648 B) means
it was rewritten; a branch flip inside it is unlikely to still mean the same
thing.

```bash
# the report gives function_range for both versions
binpatch inspect --profile versions/<old>.json --source ./old-binary
```

### 3b. Look at the callers

A decision has to be consumed by someone. Find the call sites and see what they
do with the result:

```
BL    <callee>
CBNZ  x0, error_path        ; Go's `if err != nil`
LDR   x0, [sp, #N]          ; success path reloads the return register
```

That last line is the safety proof: the success path does not use the returned
value, so skipping the error branch cannot corrupt state. If the instruction
after the check is *not* a reload, stop — you do not understand the call
convention yet.

If that shape holds, `call-site-check` applies.

### 3c. If neither shape exists

Then the behaviour really moved, and the honest answer is "not yet". Record what
you learned, keep the old version, and revisit. Writing a new strategy is fine —
that is what the registry is for — but only after you can state in one sentence
what the new anchor is and why it is stable.

---

## 4. Record it

Add or update `versions/<new>.json`, and add a row to the README table. Include:

- the source hash you validated against;
- the expected patch sites;
- what the verification covered;
- **what you did not verify**, and why.

The last item is the one that saves the next person.

---

## Failure modes worth remembering

| Symptom | Likely cause |
|---|---|
| Binary starts, version correct, behaviour unchanged | patched the wrong branch (see the two-loop case) |
| `expected 1, found 2` | several similar loops; narrow by layout, not by address |
| Signature valid but the OS kills the process | ad-hoc linker-signed; re-sign with `codesign --force --sign -` |
| Verify passes on both builds | checks are not discriminating |
| Batch mode hangs on both builds | environment issue, not the patch — verify the interactive path instead |
