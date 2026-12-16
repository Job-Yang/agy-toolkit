# Background: why a pinned patch, and why it is only one of four layers

This project grew out of a long write-up on getting a Google account treated as
"not in China" on macOS. The conclusion of that exercise was uncomfortable: the
binary patch is the *last* layer, and on its own it fixes nothing.

Keeping the four layers written down here is deliberate. A patch repository that
only documents the patch teaches the wrong lesson.

---

## The four leak surfaces

Google decides "where you are" from several independent signals. Changing one
does not change the others.

| Layer | What leaks | What fixes it |
|---|---|---|
| **Location permission** | a site or app still holds macOS location access; a proxy IP does not replace coordinates | deny location per-site, audit the allow list, check the OS privacy settings |
| **Profile container** | work and personal accounts sharing one browser profile share cookies, device signals and site permissions | separate profiles, one identity each |
| **Split-tunnel coverage** | only a few AI domains are proxied; terms, account and API traffic still leave via the default route. A CLI upgrade can also change the executable path a rule matches | cover the real executable path, enable remote DNS, verify the actual request egress |
| **Egress and account region** | the current exit is one country while the account's associated country is another; the account's region does not follow a VPN | check both separately; use the official appeal honestly |

The patch in this repository addresses none of these. What it addresses is a
*fifth* thing that appears after the first four are handled: the client's local
account-tier check refuses to proceed even when the network and account are
fine.

> If the restriction message is about location, the patch is not the problem —
> the first four layers are. Fix those first.

## Why the patch is version-pinned

The check lives in compiled code. There is no configuration switch for it, and
no supported way to ask the client to skip it. The only options are:

1. keep an older build that still works, or
2. change the instruction that makes the decision.

Option 2 means every release needs its own patch, verified against that exact
build. That is the cost of the approach, and it is why this repository is
organised around **versions** rather than around a single patch.

## Why "pinned" and not "auto-updating"

An auto-updater replaces the binary, which silently discards the patch. Worse,
it replaces it with a build nobody has verified. So:

- auto-update stays off, permanently;
- upgrades are manual, one version at a time;
- the previous version stays installed and switchable.

This is the same discipline as pinning a dependency: you move when you have
decided to move, and you can go back.

## What the patch actually changes

Both supported versions end up in the same place: the client stops treating the
account as ineligible. They get there differently because the code changed —
see `docs/versions/1.5.26.md` and `docs/versions/1.5.31.md`.

The mechanics are in `docs/methodology.md`. The acceptance rules are in
`docs/acceptance.md`.
