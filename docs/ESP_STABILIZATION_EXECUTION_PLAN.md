# ESP Stabilization Execution Plan

Status: public execution plan

This document records the public architecture, run order, dependencies,
acceptance criteria, and non-sensitive status for the final ElastOS Shell
Protocol stabilization. Private operator provenance, machine-specific paths,
process identifiers, account and recovery details, local artifact hashes, and
other private evidence remain outside the repository.

## Governing Boundaries

1. Runtime owns identity, authority, routing, lifecycle, audit, and canonical
   principal-scoped state.
2. Providers own operation and protocol semantics.
3. Capsules invoke typed, capability-secured ElastOS Bus resources and do not
   receive host topology or ambient network authority.
4. Carrier is authenticated off-box transport when selected. It is not the
   capsule API and is not required for local dispatch.
5. Home correlation identifiers grant no authority. Signed launch and session
   authority remains canonical.
6. Browser guests have no ambient network authority. Net and Exit are explicit
   Runtime services.
7. Platform adapters may use private implementation addresses internally, but
   capsules and Home never branch on local versus remote topology.
8. One operation has one canonical path. Compatibility code requires a proven
   installed or persisted caller.
9. Source tests do not replace installed-artifact or physical-target evidence.
10. Cleanup must not risk principal, passkey, Recovery, Wallet, provider, or
    installed Runtime state.

## Branch Topology

The final ESP review series is reconstructed directly on the exact published
Shell Protocol review base in a fresh worktree. Superseded stabilization,
fixup, and publication-candidate branches are evidence only; they are not
parents in the publication topology.

```text
published Shell Protocol review base
  -> reconstructed 17-commit ESP source/documentation review series
       -> separately reviewed deterministic build-lock commit
            -> reviewed, published, and frozen ESP parent
                 |-> Browser transport work
                 `-> Carrier reconciliation
```

Browser VM transport and Carrier reconciliation remain separate from the ESP
publication series. Browser transport evidence is not a dependency for
publishing the ESP series for review. Carrier reconciliation may begin once the
ESP parent is published and frozen, independently of Browser product
completion.

## Scope Classification

### Preserve and reconstruct

- uCity/GBA exact selected-resource projection.
- Opaque GBA frame and pinned non-threaded mGBA.
- Trusted top-level Home ownership of one closed, bounded first-party Clipboard
  edge. Browser is the only read-capable capsule; approved Wallet address,
  Wallet Recovery Key, Library, and Documents writes use the same Home-owned
  protocol. Opaque capsule frames receive no OS Clipboard permission and have
  no direct Clipboard API or compatibility fallback.

### Repair in ESP

- Home refresh persistence through one trusted, principal-scoped Runtime state
  path.
- Host Clipboard target, purpose, request, replay, timeout, lifecycle,
  user-action, and payload bounds, plus guest Clipboard decoded-size,
  encoded-chunk, count, interruption, and reset bounds.

### Excluded from frozen dirty evidence

- TURN and Browser network experiments.
- Dynamic VZ bridge discovery.
- Shared global guest addresses or global session credentials.
- Test-only topology templates that production setup does not emit.

### Separate Browser transport work

- Linux/crosvm per-session private media transport.
- macOS VZ private host transport and no-network semantics.
- Physical Mac, Linux x86_64, and Jetson product evidence.

### Deferred

- Browser Engine service over Carrier.
- Windows, Android, Intel Mac, and WSL adapters.
- GPU acceleration without target evidence.

## Status Vocabulary

- `PENDING`: a dependency is not yet accepted.
- `RUNNING`: one worker is executing the run.
- `BLOCKED`: a precise external or acceptance dependency prevents progress.
- `REVIEW`: implementation is complete and awaits independent review.
- `ACCEPTED`: the reviewed result is accepted.
- `DEFERRED`: the run is intentionally outside the active critical path.

## Safety and Recovery Runs

### SAFE-00 — Freeze unpublished evidence

Status: `ACCEPTED`

Depends on: none

Acceptance:

- The exact source commit, tree, divergence, dirty patch, and untracked
  evidence are inventoried without mutation.
- Dirty changes are classified by product concern.
- Running localhost artifact parity is recorded without stopping services.

### SAFE-01 — Preserve principal and Wallet state

Status: `ACCEPTED`

Depends on: `SAFE-00`

Acceptance:

- Runtime-owned authority and Wallet state is derived from source and installed
  configuration rather than filename guesses.
- The minimal private backup is independently restorable by inventory.
- Replaceable VM, Browser, build, log, and capsule artifacts are excluded.
- Secret content never enters logs or repository files.

### SAFE-02 — Reclaim only reproducible space

Status: `ACCEPTED`

Depends on: `SAFE-01`

Acceptance:

- Only reproducible caches with no live ownership are eligible.
- Authority, source, dirty worktrees, installed artifacts, and runtime data are
  unchanged.
- Backup integrity and running service identity are reverified afterward.

### RECOVERY-00 — Validate candidates without mixing authority

Status: `ACCEPTED`

Depends on: `SAFE-01`; `SAFE-02` recommended before isolated execution

Acceptance:

- Each preserved authority set is validated independently.
- Original roots and private backup files remain unchanged.
- No network transaction, signing effect, or chain broadcast occurs.
- Only public account facts are used for operator selection.
- No candidate is called restored before passkey-bound authority and Wallet
  state open coherently.

### RECOVERY-01 — Evaluate one explicitly selected managed account

Status: `ACCEPTED`

Depends on: `RECOVERY-00` and explicit operator selection

Acceptance:

- Only one explicitly selected, principal-bound account is eligible.
- Existing typed Wallet recovery operations are used or the run stops.
- Both old-account and current-principal authority require fresh proof.
- Recovery material never reaches repository files, logs, clipboard, chat, or
  external networking.
- Incompatibility produces a bounded helper design, not automatic Runtime
  compatibility or a partial import.

### RECOVERY-02 — Choose the smallest safe migration path

Status: `DEFERRED`

Depends on: `RECOVERY-01`

Acceptance:

- The review uses synthetic credentials and no real recovery material.
- Both ceremonies remain owned by reviewed authority paths.
- Custody lifetime, replay resistance, cleanup, rollback, and failure behavior
  are explicit.
- Product UI is preferred unless a smaller in-memory relay is demonstrably
  necessary.

### RECOVERY-03 — Prepare and review the chosen mechanism

Status: `DEFERRED`

Depends on: `RECOVERY-02`

Acceptance:

- The selected runbook or relay is proven only with synthetic recovery objects
  and virtual credentials.
- Wrong origin, account, intent, object, and replay fail closed.
- No generic provider authority, secret persistence, external socket, or
  partial import exists.
- Independent review identifies the exact approved mechanism.

### RECOVERY-04 — Execute the reviewed one-shot migration

Status: `DEFERRED`

Depends on: `RECOVERY-03` approval and operator presence for both ceremonies

Acceptance:

- Both credentials are completed against the intended loopback origins.
- Exactly one selected account is imported.
- Runtime-authored receipts bind export and import to the exact object.
- No chain effect occurs.
- Failure before terminal import leaves the current Wallet unchanged.
- Cleanup removes only ephemeral execution state and proves no secret residue.

Deferred recovery work does not block ESP stabilization or publication. Private
backup material remains protected from ordinary branch, cache, worktree, and
data-root cleanup.

## ESP Stabilization Runs

### ESP-01 — Create the final stabilization branch and recover GBA

Status: `ACCEPTED`

Depends on: `SAFE-00`; `SAFE-02` recommended before builds

Acceptance:

- The branch is reconstructed directly from the exact published Shell Protocol
  review base.
- This public plan retains stable run IDs, dependencies, criteria, and
  non-sensitive status without private operator evidence.
- uCity runs through the opaque, pinned non-threaded mGBA projection.
- Save and state storage is bound to the exact selected uCity resource.
- Viewer and resource substitution fail closed.
- No Clipboard, Home persistence, TURN, VZ, crosvm, Carrier, or Wallet change
  is included.

### ESP-02 — Bound Browser Clipboard

Status: `ACCEPTED`

Depends on: `ESP-01`

Acceptance:

- The trusted top-level Home host is the only OS Clipboard authority and
  requires a visible Home-owned action for each read or write.
- The opaque Browser frame receives no Clipboard permission or direct fallback.
  Guest Clipboard content is bound to explicit local intent, and guest input
  remains Runtime-mediated.
- Decoded text, encoded chunks, and chunk count are explicitly bounded.
- Invalid, partial, interrupted, overflowing, or abandoned sequences reset
  deterministically without stale state.
- Source and packaged branch artifacts match. Installed and served parity
  remains an `ESP-06` acceptance requirement.

### ESP-03 — Restore Home refresh persistence

Status: `ACCEPTED`

Depends on: `ESP-02`

Acceptance:

- Refresh restores the same open desktop for the same principal and trusted
  browser context.
- Closed windows remain closed and geometry, minimization, and focus order are
  preserved.
- Context identifiers grant no authority.
- Foreign, missing, corrupt, and obsolete state fail safely.
- One canonical principal-scoped Runtime state path exists, with no opaque-frame
  local-storage fallback.

Refresh restoration remains the retained product contract. Its source
implementation is accepted, but it remains uninstalled on localhost until
`ESP-06` installs and verifies the exact reviewed candidate.

### ESP-04 — Independent source review

Status: `ACCEPTED`

Depends on: `ESP-01` through `ESP-03`

Acceptance:

- GBA provenance and operation, Clipboard bounds, Home persistence, and
  principal isolation are reviewed against their contracts.
- Formatting, entropy, WCI, and focused tests pass.
- TURN, VZ, crosvm, Carrier, and unrelated changes are absent.
- The public plan and private ledger agree on public status.

### ESP-05 — Reconstruct the review series

Status: `REVIEW`

Depends on: `ESP-04`

Acceptance:

- Accepted behavior is reconstructed from the published review base in a fresh
  clean worktree.
- The final target is exactly seventeen nonempty authority-bound source and
  documentation review commits above that base, followed by one final,
  separately reviewed deterministic build-lock commit containing only the
  standalone local Exit lockfile.
- Corrections are folded into their coherent authority-bound commits.
- Every accepted source commit maps exactly once within the seventeen-commit
  source/documentation series; the build-lock commit is recorded separately.
- Principal-root activation accepts neither a protection record nor envelope
  syntax as proof. Every declared existing envelope must authenticate and
  decrypt under the exact retained protection or the exact verified
  Recovery Kit-derived candidate before any Recovery mutation. Plaintext
  returns a bounded migration-required outcome; malformed, tampered, wrong-key,
  and undecryptable envelopes fail closed distinctly.
- Protection configuration and complete declared-object encryption remain
  separate status facts. Recovery surfaces expose only bounded counts and action
  codes, never object paths or key material.
- Passkey/UI-mediated activation and migration for an unprotected legacy root
  remains open. The journaled offline helper continues to repair exact selected
  objects only on an already-protected offline root.
- Final-tree equivalence and per-commit gates pass without pushing.

### ESP-06 — Install the exact localhost candidate

Status: `PENDING`

Depends on: `ESP-05`, independent acceptance of the deterministic build-lock
commit, `SAFE-01`, and the accepted operator data-root decision

Acceptance:

- The exact reviewed candidate is installed while preserving the selected
  canonical Runtime data root and rollback.
- Built, installed, and served artifacts match their receipts.
- Accidental untracked artifacts and stale receipts are rejected or replaced
  by committed exact artifacts.
- Home login, Wallet visibility, persistence, uCity, Clipboard, connectors,
  Recovery, and Browser launch are verified without claiming Browser transport
  completion.
- Every first-party capsule Clipboard operation crosses the same canonical,
  visible-user-action Home edge; opaque frames retain no direct Clipboard
  access or iframe Clipboard permission.

### ESP-07 — ESP localhost acceptance

Status: `PENDING`

Depends on: `ESP-06`

Acceptance:

- A human verifies the ESP-owned launch, Home and Browser shell lifecycle,
  trusted host Clipboard edge, Wallet, connector, Recovery, persistence, and
  truthful failure paths against the exact installed candidate.
- Browser launch is accepted when Runtime and Home report its success or
  failure truthfully and completely clean up the failed page, VM, provider, and
  storage lifecycle. Decoded Browser frames, guest Clipboard transport,
  audio/video, ICE, and network-denial evidence remain Browser transport work
  and are not acceptance criteria for this ESP run.
- Source tests alone cannot accept this run.

### ESP-08 — Final read-only publication review

Status: `PENDING`

Depends on: `ESP-07`

Acceptance:

- Every commit, final tree, divergence, document, authority boundary, product
  result, artifact receipt, secret gate, and remaining blocker is reviewed.
- Publication for review is recommended only for ESP behavior proven by
  matching evidence. Open Browser transport blockers are recorded but do not
  block that recommendation.
- Missing decoded-frame, guest Clipboard transport, audio/video, ICE, or
  network-denial evidence still blocks Browser product and merge-readiness
  claims.
- No mutation or history rewrite occurs.

### ESP-09 — Publish one reviewed commit

Status: `PENDING`

Depends on: `ESP-08` recommendation and explicit approval for the named commit

Acceptance:

- The exact commit, parent, tree, diff, divergence, and verification are shown
  before publication.
- Exactly one approved fast-forward commit is pushed and the remote ref is
  verified.

### ESP-10 — Freeze the final ESP parent

Status: `PENDING`

Depends on: all approved ESP commits published

Acceptance:

- The published branch is clean, exact, and has zero unexpected divergence.
- All ESP gates are complete.
- The accepted Browser and Carrier dependent bases are recorded without
  implementation changes.

## Browser VM Transport Runs

Browser VM transport blocks cross-platform Browser product claims but remains
outside the ESP publication series and does not block publishing that series
for review. It still blocks Browser product and final merge-readiness claims.

The currently observed macOS transport blockers are public architecture facts,
not ESP publication dependencies:

- VZ currently defaults to NAT while reporting `runtime_net_only`.
- The intended private media address is not reliably installed after DHCP.
- Selkies emitted zero engine ICE candidates.
- Stale Browser service ownership requires deterministic cleanup before a
  replacement service can be trusted.
- A stale macOS VZ storage-device holder can retain the Browser disk attachment
  after a failed launch. Detecting, shutting down, and reaping that holder
  belongs to the existing macOS Browser adapter lifecycle work, not to ESP
  Clipboard or publication acceptance.

### BROWSER-00 — Define and prove the adapter contract

Status: `PENDING`

Depends on: `ESP-10`

Acceptance:

- Runtime and platform adapters own one bounded per-session transport
  descriptor with unique identity, private endpoints, per-session credentials,
  cleanup ownership, and redacted receipts.
- A host-leakage audit classifies every shared Runtime, capsule, Home, setup,
  launcher, process, network, clipboard, permission, storage, and
  binary-discovery assumption by host and topology.
- Capsules and UI retain only typed Browser display-session, Net, Exit, Wallet,
  and lifecycle facts and never branch on host OS or local versus remote
  topology.
- An explicit support matrix covers macOS VZ, Linux x86_64 crosvm, Jetson
  arm64 crosvm, and non-KVM remote-engine consumer roles, distinguishing
  source-only, blocked, and physically proven claims.
- macOS private-network feasibility, entitlement, signing, concurrency, and
  fail-closed behavior are proven before production edits.

### BROWSER-01 — Repair Linux/crosvm session transport

Status: `PENDING`

Depends on: `BROWSER-00`

Acceptance:

- Launcher-owned per-session subnet, port, credentials, firewall, TURN child,
  and cleanup replace setup-time global topology.
- The private link has no default route.
- Producer/consumer tests prove production emits what the launcher consumes.
- Concurrency, cleanup, redaction, network denial, and artifact parity pass.

### BROWSER-02 — Repair macOS VZ network semantics

Status: `PENDING`

Depends on: `BROWSER-00` and `BROWSER-01`

Acceptance:

- No network means no NIC; Browser never receives NAT.
- Every concurrent Browser VM receives a unique private transport without
  bridge cold-start discovery or global guest addresses.
- Startup, cleanup, entitlement, signing, concurrency, and fail-closed
  behavior pass.

### BROWSER-03 — Harden cross-platform gates

Status: `PENDING`

Depends on: `BROWSER-01` and `BROWSER-02`

Acceptance:

- Setup, configuration, launcher, entropy, source-home, and target audits assert
  the same per-session contract.
- Frame continuity, input, audio, reconnect, close, cleanup, network denial,
  redaction, and artifact parity are verified.
- Fixtures cannot conceal production topology mismatches.

### BROWSER-04 — macOS physical evidence

Status: `PENDING`

Depends on: `BROWSER-03`

Acceptance:

- Exact-artifact VZ proof covers Home-authorized launch, private transport, no
  ambient egress, frames, audio, input, resize, hold, reconnect, concurrency,
  close, and orphan cleanup.

### BROWSER-05 — Linux x86_64 physical evidence

Status: `PENDING`

Depends on: `BROWSER-03`

Acceptance:

- Exact-artifact crosvm proof covers private transport, relay reachability, no
  default route, direct network denial, frames, audio, input, resize, hold,
  reconnect, close, failure cleanup, and no orphaned host resources.

### BROWSER-06 — Jetson physical evidence

Status: `PENDING`

Depends on: `BROWSER-03`

Acceptance:

- Exact-artifact arm64 crosvm proof covers the complete Browser journey,
  network denial, media continuity, input, lifecycle, and cleanup.
- CPU rendering is accepted explicitly unless GPU support is separately proven.

### BROWSER-07 — Final Browser transport review

Status: `PENDING`

Depends on: `BROWSER-04` through `BROWSER-06` accepted or precisely blocked

Acceptance:

- Source and physical evidence bind to one exact commit and tree.
- NAT fallback, global transport state, topology leakage, duplicate truth,
  ambient authority, stale fixtures, secret leakage, and unsupported platform
  claims are absent.
- Publication is recommended only for targets actually proven.

## Carrier Reconciliation Runs

Carrier remains frozen until the ESP parent is published and frozen at
`ESP-10`. Reconciliation may then begin independently of Browser product
completion. Remote Browser product service is not part of Carrier core.

### CARRIER-00 — Read-only parent reconciliation

Status: `PENDING`

Depends on: `ESP-10`

Acceptance:

- The complete Carrier-owned history and every overlapping ESP contract is
  inventoried without mutation.
- Reconstruction, conflict ownership, rollback, and verification are explicit.

### CARRIER-01 — Reconstruct on the frozen ESP parent

Status: `PENDING`

Depends on: `CARRIER-00`

Acceptance:

- Only the Carrier-owned history is transplanted onto the exact frozen parent.
- Superseded ESP work and duplicate Wallet authority are excluded.
- Runtime/provider versions, mappings, dependencies, collaboration, content,
  documents, and tests match accepted contracts.
- Range-diff and focused gates pass without publication.

### CARRIER-02 — Source and artifact gate

Status: `PENDING`

Depends on: `CARRIER-01`

Acceptance:

- Source, dependency, audit, formatting, WCI, authenticated protocol,
  collaboration, content, lifecycle, entropy, and artifact gates pass.
- Superseded ancestry, generic Wallet authority, raw provider invocation,
  compatibility fallbacks, secrets, machine paths, and Browser product
  semantics are absent.

### CARRIER-03 — Mac and Linux Carrier/Collaboration evidence

Status: `PENDING`

Depends on: `CARRIER-02`

Acceptance:

- Distinct Runtime identities, trusted service binding, signed requests and
  replies, substitution and replay rejection, revocation, truthful outcomes,
  typed collaboration, reconnect delivery, duplicate suppression, and
  Runtime-authored receipts are proven on exact artifacts.

### CARRIER-04 — Content availability evidence

Status: `PENDING`

Depends on: `CARRIER-03`

Acceptance:

- Immutable content is published, claimed, fetched, and verified by exact CID
  and digest through canonical providers.
- Forged, stale, replayed, and substituted claims fail.
- Mock HTTP, raw Carrier files, and generic provider invocation are not used.

### CARRIER-05 — Linux/KVM lifecycle evidence

Status: `PENDING`

Depends on: `CARRIER-02`

Acceptance:

- Launch, failed launch, crash, restart, stop, and owner drop are exercised.
- Processes, sockets, directories, routes, and sessions clean up without
  deleting replacement generations.

### CARRIER-06 — Final Carrier review

Status: `PENDING`

Depends on: `CARRIER-03` through `CARRIER-05` accepted or precisely blocked

Acceptance:

- All source, artifact, platform, content, collaboration, and lifecycle
  evidence binds to one exact commit and tree.
- Lost behavior, superseded ancestry, duplicate authority, raw transport
  exposure, Wallet/Browser semantics in Carrier, compatibility fallbacks,
  stale truth, secrets, and unrelated changes are absent.

## Final Cleanup Run

### CLEANUP-00 — Remove only proven duplicates

Status: `PENDING`

Depends on: frozen ESP publication, verified canonical Runtime state, retained
deferred recovery material, and separately classified Browser transport and
Carrier evidence

Acceptance:

- Every branch, worktree, detached checkout, backup ref, build cache, and data
  root is classified as canonical, unique evidence, byte-identical duplicate,
  reproducible cache, or ambiguous state.
- Exact deletion candidates and expected recovered space are reviewed before
  any deletion.
- Deletion is a later, separately approved action.

## Change Control

- A failed criterion is classified as an in-run defect, a named child blocker,
  deferred work, or an invalid gate before creating another run.
- Fixups to unpublished work are folded into their coherent commit.
- Compatibility paths are not added solely for abandoned intermediate states.
- Every status transition records public-safe commit, tree, cleanliness, tests,
  and blockers.
- `TASKS.md` records remaining product work.
- `state.md` records verified current truth.
- `elastos/CHANGELOG.md` records completed release behavior.
- This plan records execution order and public status; private operator
  provenance remains outside the repository.
