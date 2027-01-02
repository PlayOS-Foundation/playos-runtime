> **License:** see [`README.md`](README.md) `## License`, `LICENSE` and `NOTICE`/`THIRD_PARTY_NOTICES.md`.

# AGENTS.md — playos-runtime

> **Implementation status:** 🟢 Protocol XML, the trusted control-socket client (`libplayos-trusted`), the shared durable store (`libplayos-store`, Sprint 102 / ADR-0023) and the package/catalog verification library (`libplayos-verify`, Sprint 24). `protocols/playos-v1.xml` defines the private Wayland interfaces; `src/trusted_control.c` builds `libplayos-trusted`; `src/store.c` + `include/playos-runtime/store.h` build `libplayos-store`. The IPC framing sources it links against live in `playos-init/ipc/` (canonical, also mirrored under `playos-refdistro/src/playos-init/ipc/`).

`src/trusted_control.c` resolves the control socket from `PLAYOS_RUNTIME_DIR` (default `/run/playos/control.sock`; a compile-time `CONTROL_SOCK_PATH` override for tests wins first) — Sprint 135 session support.

This repository defines the **internal runtime protocols** — the Wayland protocol XML and IPC message types that connect `playos-init`, `playos-compositor`, `playos-shell`, and `playos-overlay`. Games do not use this directly; they go through `libplayos` (see `playos-platform-api`).

## Specification Reference

Before touching any file here, read:
- [`playos-spec/src/runtime-ipc.md`](https://github.com/PlayOS-Foundation/playos-spec/blob/main/src/runtime-ipc.md) — IPC framing, all message types, lifecycle fd protocol
- [`playos-spec/src/wayland-protocol.md`](https://github.com/PlayOS-Foundation/playos-spec/blob/main/src/wayland-protocol.md) — private Wayland protocol design and trust model
- [`playos-spec/src/security-model.md`](https://github.com/PlayOS-Foundation/playos-spec/blob/main/src/security-model.md) — socket permissions, trusted group

## Repository Layout

```
protocols/
└── playos-v1.xml       ← Private Wayland protocol XML

include/playos-runtime/
├── trusted_control.h   ← libplayos-trusted public API (control-socket client)
├── store.h             ← libplayos-store API (versioned atomic durable store)
└── verify.h            ← libplayos-verify API (GPK1/catalog/entitlement verification)

src/
├── trusted_control.c   ← synchronous and fire-and-forget control messages
├── store.c             ← durable JSON envelope store (S102)
├── verify.c            ← bounded JSON + GPK1/catalog/entitlement verifier (S24)
├── verify_sha256.c / verify_sha512.c / verify_ed25519.c ← self-contained crypto (renamed from init)

tests/
├── test_trusted_control.c
├── test_store.c
└── test_verify.c + fixtures/ (S24 golden + negative packages/catalogs)

CMakeLists.txt           ← trusted client + wayland-scanner glue generation
```

> **Note:** IPC framing comes from `playos-init/ipc/` (canonical; the copy under `playos-refdistro/src/playos-init/ipc/` must stay byte-identical). This repo owns the protocol XML and the trusted client, not the server side.

## IPC Protocol Rules — Critical

- **Socket path**: `/run/playos/control.sock`, mode `0660`, group `playos-trusted`.
- **Frame format**: 4-byte magic `PLOS` + 4-byte LE length + JSON body. Never change the magic or frame layout without a new ADR.
- **Every message** must carry `"v": 1` (protocol version field). Receivers must reject unknown versions.
- **Message type strings** are the stable ABI — do not rename them. Add new types; never remove old ones while any component still sends them.
- **Lifecycle fd**: single-byte events over a pipe fd (`PLAYOS_LIFECYCLE_FD` env var). Values are defined in `ipc.h`.

## Wayland Protocol Rules

- `protocols/playos-v1.xml` is consumed by `wayland-scanner` in `playos-compositor` and `playos-shell`. Do not rename interfaces or requests without bumping the version attribute and coordinating with both consumers.
- The three interfaces are: `playos_manager_v1`, `playos_shell_v1`, `playos_overlay_v1`. Do not merge or split them without an ADR.
- Only `playos-trusted` group processes may bind `playos_manager_v1`.

## Code Conventions

- C99, no external runtime dependencies beyond libc and libwayland-server (for the XML scanner output).
- All exported symbols prefixed `playos_ipc_` or `playos_lifecycle_`.
- IPC helpers are **not** thread-safe — callers must serialize. Document this on every public function.

## Build Commands

```sh
cmake -B build
cmake --build build
# Generate Wayland glue (done automatically by CMake):
wayland-scanner server-header protocols/playos-v1.xml gen/playos-v1-protocol.h
wayland-scanner private-code  protocols/playos-v1.xml gen/playos-v1-protocol.c
```

## What NOT to Do

- Do not put compositor rendering logic here — that belongs in `playos-compositor`.
- Do not add game-facing API here — that belongs in `playos-platform-api`.
- Do not change the IPC socket path or permissions without updating `playos-spec/src/security-model.md` and `playos-spec/src/runtime-ipc.md`.
- Do not introduce a dependency on wlroots from this repo — it must remain linkable by `libplayos`'s real backend without pulling in compositor internals.
