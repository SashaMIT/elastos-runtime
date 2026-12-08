# Bus v2 shared interface draft

Status: DRAFT for #181. Not frozen. The freeze gate stays in #463.
Both teams review and pin this draft by its commit. Changes land as further
commits on this branch, so each review names the commit it read.

The draft is WIT plus this note. It changes no Runtime code, no manifest code
and no digest. Bus v1 (`elastos/wit/elastos-bus-v1.wit`) is unchanged.

## Layout and versions

- One WIT package, `elastos:bus@2.0.0`, in `elastos/wit/bus-v2/`, one file per
  main interface and one file for the worlds. `surface.wit` also holds the
  type-only `surface-types` interface.
- The package keeps `2.0.0` because the fork-shipped interfaces already pin
  that package version. The proposed interfaces use the feature gate below;
  the package version does not mark them as shipped.
- Each interface carries its own version gate. Shipped interfaces say
  `@since(version = 2.0.0)`. Proposed interfaces and their items say
  `@unstable(feature = bus-v2-proposed)`, so a toolchain leaves them out unless
  that feature is switched on. A later change to one interface adds a new
  `@since` on that file only.
- This replaces pinning one whole file by SHA-256. Our fork pins
  `elastos_bus_v2_wit_sha256` over one file today. Proposed rule: a manifest
  names the world and the package version; a review pins the commit.
- Package boundaries stay open. The draft keeps one package name, and the #181
  prototype shows where any split belongs.

## Interfaces

"Shipped" means shipped in the ElastOS fork Runtime (`spike/agent-host` at
`44cdf40c4`, file `elastos/wit-bus-v2/elastos-bus-v2.wit`). Upstream develop
ships Bus v1 only.

| Interface | File | Status | Version | What it does |
| --- | --- | --- | --- | --- |
| types | types.wit | shipped | 2.0.0 | Shared types: errors, string grant id, events |
| runtime | runtime.wit | shipped | 2.0.0 | Launch facts |
| identity | identity.wit | shipped | 2.0.0 | Caller facts |
| capabilities | capabilities.wit | shipped | 2.0.0 | Ask for a grant; returns a string id |
| providers | providers.wit | shipped | 2.0.0 | Generic invoke with byte streams; v2 guests may only `read` |
| clock | clock.wit | shipped | 2.0.0 | Monotonic guest time and sleep |
| random | random.wit | shipped | 2.0.0 | Random bytes, at most 65,536 per call |
| ui | ui.wit | shipped | 2.0.0 | Render-only typed document |
| lifecycle | lifecycle.wit | shipped | 2.0.0 | Resident loop over an event stream |
| world product-capsule-v2 | worlds.wit | shipped | 2.0.0 | The shipped app world |
| handles | handles.wit | proposed | gate | Grant as a host-side handle (point a) |
| files | files.wit | proposed | gate | Typed file calls; ranged reads and revision guards for reads and writes |
| reach | reach.wit | proposed | gate | Reach a person by DID or a typed service with a named operation (point c) |
| surface-types | surface.wit | proposed | gate | Text spans only; imports no interfaces |
| surface | surface.wit | proposed | gate | Typed document, buttons and one text entry (point b) |
| input | input.wit | proposed | gate | Typed press and entry; save uses a write grant and a document revision guard (point b) |
| resident | resident.wit | proposed | gate | lifecycle with typed input and handle-keyed revokes |
| world product-capsule-v2-proposed | worlds.wit | proposed | gate | The world the proposals add up to |

Removed: `credentials` and its `presented` stub. No app used it. Our fork's
Runtime already refuses a guest that imports it
(`v2_refuses_the_removed_credentials_interface`,
`elastos/crates/elastos-server/src/component.rs`).

The shipped files match our fork's Runtime WIT item for item. Our fork's
in-review branches add buttons and a text entry by editing `types` and `ui`. The
draft carries those as the proposed `surface` and `input` instead, because a
variant case cannot be feature-gated.

The proposed world uses `surface-types.span` and imports no `ui` interface,
including through its other imports. The shipped `ui` keeps its own span type.

`random.fill` accepts lengths from 0 to 65,536 bytes inclusive. A larger request
traps; the function has no error result. `clock` is monotonic guest time in
milliseconds, rather than wall time or a Unix timestamp. In the pinned fork,
it starts at zero and advances to the greater of its current value and the
`sleep-until-ms` deadline. Both clock calls use that same time base.
These are the shipped host semantics in `component.rs:3462-3507,3578-3598` and
`fuel_bucket.rs:81,101,190-201`, under
`elastos/crates/elastos-compute/src/providers/` at the fork commit named above.

## Our position on the four freeze points

Evidence paths are in the ElastOS fork (`Elacity/elastos-agent-host-spike`).

### (a) Host-side permission handles

Position: adopt `handles.grant` before the freeze, and remove string grant ids
from every capsule-facing call and event. A revoke event names the grant by a
key that carries no authority.

Evidence: our host already keeps one grant book per running instance and closes
it on stop, so only the wire still uses a string. See `GrantBook` in
`elastos/crates/elastos-compute/src/providers/bus2_ui.rs`, and `begin_grant` and
`finish_grant` in `elastos/crates/elastos-compute/src/providers/component.rs`.
Tests in that file:
- `forgetting_an_instance_takes_its_entry_and_principal_away`
- `hold_refuses_a_revoked_id_and_a_closed_book`
- `revoke_all_includes_a_grant_recorded_while_it_waits`
- `a_real_revoke_during_a_request_refuses_the_new_grant`

Not built yet: the handle as a WIT resource in our host.

### (b) Typed user-input authorization

Position: input reaches the guest typed, as a press or an entered text, each
naming the frame revision. The Runtime delivers it only when all of these hold:
the instance's own person acted on the Runtime-owned surface, the revision is
current, the frame declared the action, and the input has not been delivered
before for that revision. A save writes the text the Runtime delivered to the
document the app was launched with. The guest supplies `on: borrow<grant>`,
the same host-side grant type as `files.write`, with write authority for that
document; the guest sends no text bytes.

`save-entered.revision: u64` selects the UI frame for the delivered entry.
`if-revision: option<string>` checks the stored document revision, exactly as
in `files.write`: a supplied value must match atomically or the Runtime returns
`bus-error.conflict` and leaves the document unchanged. An absent value skips
that document revision check. `saved.revision` is the new document revision.

`surface.button.grant`, when present, authorizes the button's action on the
grant's resource. The Runtime checks it before delivering the press. An absent
grant gives the press no resource authority. The capsule can display a button;
the Runtime owns the permission check.

Evidence: Documents as a real Bus v2 app:
- Spike PR #2013 (Documents component).
- #1996 (launch document, merged).
- #1989 and #1990 (buttons and presses).
- #1994 (typed frame).
- Text entry, branch `claude/ap5-s7-text-entry` (`459e5b41f`). Tests:
  - `entry_refuses_wrong_principal_revision_action_text_and_missing_frame`
  - `entry_concurrent_submissions_deliver_once`
  - `entry_text_stays_with_the_named_app_and_revision`
- Save, branch `claude/ap5-s9-save` (`b6c45feef`, `4b8379022`). Tests:
  - `write_takes_only_the_entered_bytes_to_the_launched_document`
  - `launch_save_refusal_rows`
  - `launch_save_conflict_spends_the_token`

Caveats: these slices are still in review on our fork. On the wire today the
text arrives as untyped `user-input(list<u8>)` and a press as `pressed(string)`.
The draft makes both typed.

### (c) Principle 4 routing

Position: a capsule calls `reach.send` with a person's DID or a typed service
name, an operation string, a grant handle and a body. The operation lets the
Runtime check and record permission per operation without parsing the body.
The Runtime picks the route. No address, URL,
host, port, peer id or topic is capsule-facing, and neither are Carrier
internals or raw HTTPS egress. Until a route is approved, `send` answers
`unavailable`.

Evidence:
- Our Runtime refuses every `peer/*` call from a v2 guest with typed
  `Unavailable` before any provider work. Test
  `v2_peer_calls_are_refused_before_the_bridge` in `component.rs`; spike
  PR #1981.
- The closed call list in `docs/BUS_V2.md` is checked by
  `elastos/crates/elastos-server/tests/bus_closed_list.rs` and
  `no_tcpip_tripwire.rs`.
- The Capsule Kit Carrier seam returns typed Unavailable. It accepts a DID only
  (no URL or fragment) and caps payloads at 64 KiB. See branch `claude/kit-s12`
  (PR #2060), tests `current_runtime_returns_typed_unavailable` and
  `invalid_dids_and_oversized_requests_fail_before_transport`.

Still open:
- How typed services are named and registered.
- Whether the Runtime vouches for the sender of an incoming message.
- Whether call audio and live streams are files or reach calls.

### (d) Component-model-async and wasmtime 48

Bus v2 uses `async func`, `stream<u8>` and `future<result>`. Our fork runs it on
Wasmtime 48.0.11, with the `component-model-async` feature on for v2 only; v1
stays synchronous (`elastos/crates/elastos-compute/Cargo.toml`, and
`component.rs` where v2 enables `wasm_component_model_async` and
`concurrency_support`). Upstream develop is on Wasmtime 36.0.24.

- Option A, stable features only. Drop `async`, `stream` and `future`. Streams
  become resources read in chunks, and events are polled.
  - For: runs on Wasmtime 36 and meets #463's "stable features" today.
  - Against: the host, the proof guests, Documents and the Capsule Kit must be
    redesigned. Calls block, and each resident instance needs its own host
    thread. Cancellation must be built by hand.
- Option B, adopt component-model-async with Wasmtime 48 pinned exactly
  (security patch bumps only). Freeze only when this stability bar is met:
  1. A Wasmtime release enables the async features we use by default, not
     behind an opt-in switch.
  2. Our committed conformance component
     (`elastos/tests/fixtures/components/bus-v2/`) loads and passes unchanged
     on that release and on the pinned one.
  3. The async binary format does not change between the two.
  Until then the draft is shared and pinned by commit, not frozen.

Recommendation: B. It is what the resident prototype already runs, and
resident events and streams depend on it.

Risk:
- The freeze date then depends on the Wasmtime and Component Model timeline,
  which we do not control.
- A change to the async format would force a rebuild of every v2 component.
- Upstream would move 12 Wasmtime majors, which is a large dependency review.
- Async host code has more cancellation paths to test.

If the bar is not met when the prototype passes, we delay the freeze rather
than ship an unstable one, and decide then whether to freeze an Option A subset.

## Parse check

wit-parser 0.254.2 and wit-component 0.254.2 ran offline from the local cargo
cache. These are the versions in our fork's lockfile.

- The package parses with the feature off and with `bus-v2-proposed` on.
- Dummy components for both worlds encode and validate, in both the sync and
  the async-callback ABI.
- The shipped world prints identical to our fork's Runtime WIT.
