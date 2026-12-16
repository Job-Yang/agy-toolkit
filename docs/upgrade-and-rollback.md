# Upgrade and rollback

The patch is the fragile part. The process around it exists so that a bad patch
costs you a switch, not an evening.

---

## Principles

1. **Auto-update stays off.** An updater replaces the binary and silently
   discards the patch.
2. **One version, one directory.** Never patch in place, never overwrite.
3. **Nothing is deleted on upgrade.** The previous version stays runnable.
4. **Switching is a single command**, so rollback is never "reinstall and hope".

## Layout

```
<data dir>/bin/
  managed-1.5.26/agy     # own patch, own manifest
  managed-1.5.31/agy     # own patch, own manifest
<data dir>/official-1.5.31   # pristine source for re-deriving the patch
```

The entry point (a small wrapper on `PATH`) names exactly one of these. Changing
that name is the entire switch.

## Deciding to upgrade

Read the release notes and ask what breaks without it. Upgrades worth taking are
the ones that fix something you actually hit — long-session corruption,
credential handling, proxy resolution, security fixes.

If nothing applies, staying is the correct answer. A newer version number is not
a reason.

## The upgrade sequence

1. **Fetch the official build**, verify its published checksum, and keep it
   untouched as `official-<version>`.
2. **Check the current profile against it** — `binpatch inspect`. A fingerprint
   mismatch means you are holding a different build.
3. **Re-derive if the shape moved.** See `docs/adapting-a-new-version.md`.
4. **Patch into a new directory**, never over the running one.
5. **Accept** with `binpatch verify`, and confirm the unpatched build fails the
   same checks.
6. **Switch the entry point.**
7. **Keep the old version** until the new one has survived a normal day.

## Rollback

Because every version lives in its own directory with its own patch, rollback is
a pointer change:

```bash
agy-switch 1.5.26      # or whatever the previous version was
```

No re-patching, no re-downloading. The old binary and its signature are still
exactly as they were when they passed acceptance.

If the rollback itself is in doubt, the backup taken before the switch holds the
previous entry-point scripts verbatim.

## When not to switch

Stop and keep the current version if any of these is true:

- the new build's function no longer has a shape any strategy recognises;
- two candidates survive disambiguation;
- the source fingerprint does not match anything you can obtain;
- acceptance fails, or passes on the unpatched build too (non-discriminating);
- you cannot state in one sentence why the change is safe.

"Not yet" is a valid result. It costs nothing; a silent bad patch costs a lot.
