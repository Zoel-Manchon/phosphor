# ◆ phosphor

![Rust](https://img.shields.io/badge/Rust-CE422B?style=flat-square&logo=rust&logoColor=white)
![egui](https://img.shields.io/badge/egui-6E7681?style=flat-square)
![baseline SHA-256](https://img.shields.io/badge/baseline-SHA--256-E8B339?style=flat-square)
![signed HMAC](https://img.shields.io/badge/signed-HMAC-1F2A37?style=flat-square)
![export JSON / CEF](https://img.shields.io/badge/export-JSON_/_CEF-1F2A37?style=flat-square)

A desktop **file integrity monitor** (FIM) written in Rust — anchor a SHA-256
baseline of a folder, then watch it in real time and see any modification,
addition or deletion the moment it happens. Amber-CRT interface, tamper-evident
by design.

> The phosphor is what makes the signal visible on a CRT. This one makes
> tampering visible on your filesystem. Don't trust it — verify it.

![demo](docs/demo.gif)

## What it does

1. **Anchor** — pick a folder; phosphor walks it, computes a SHA-256 of every
   file, and persists that snapshot (`.phosphor.json`) as the trusted baseline.
2. **Watch** — a background thread subscribes to filesystem events; the instant
   a file changes, phosphor re-verifies and the finding appears — no polling.
3. **Report** — every deviation is classified and colour-coded: **✗ modified**,
   **+ added**, **− deleted**. A green **✔ INTEGRITY OK** when the tree matches.

## Architecture

```mermaid
flowchart TB
    subgraph UI["ui/ — presentation (egui, amber-CRT)"]
        APP[PhosphorApp<br/>immediate-mode state]
        THEME[theme]
    end
    subgraph CORE["core/ — domain, zero UI deps"]
        BASE[baseline<br/>scan · hash · persist]
        INT[integrity<br/>diff → findings]
        WATCH[watcher<br/>fs events → mpsc]
        IGN[ignore<br/>gitignore-style globs]
        SIGN[signing<br/>HMAC-SHA256]
        REP[report<br/>JSON / CEF export]
    end
    OS[(OS FS events<br/>inotify · FSEvents · Win32)]
    DISK[(.phosphor.json<br/>signed baseline)]
    SIEM[(SIEM<br/>JSON / CEF)]

    APP --> BASE & INT & WATCH & IGN & SIGN & REP & THEME
    BASE <--> DISK
    SIGN -.signs/verifies.-> DISK
    WATCH -.subscribes.-> OS
    OS -.events.-> WATCH
    REP --> SIEM
    BASE -.uses.-> IGN
```

The **core** is pure and synchronous — every module (hashing, diffing, ignore
matching, HMAC, export) is unit-tested in isolation with no UI. The **watcher**
isolates all concurrency: `notify` runs an OS thread and pushes signals down an
`mpsc` channel the UI drains each frame, never blocking. No shared-memory locks,
no data races — guaranteed at compile time.

## Detection & signing flow

```mermaid
sequenceDiagram
    actor Op as Operator
    participant UI as PhosphorApp
    participant W as watcher thread
    participant OS as filesystem
    participant C as core
    participant D as .phosphor.json

    Op->>UI: set folder + HMAC key
    Op->>UI: anchor
    UI->>C: scan (skip ignored) → SHA-256 all files
    C->>D: write baseline + HMAC-SHA256 tag
    Op->>UI: watch live
    UI->>W: start watching
    Note over OS: attacker edits a file
    OS-->>W: change event
    W-->>UI: signal (mpsc)
    UI->>C: re-scan + diff vs baseline
    C-->>UI: findings
    UI-->>Op: ✗ MODIFIED + desktop notification
    Note over D: attacker can't forge a new baseline:<br/>no HMAC key, no valid signature
```

## Features

- **Anchor / verify / watch** — SHA-256 baseline, manual or real-time checks.
- **Re-baseline** — accept the current state as the new trusted snapshot.
- **Ignore patterns** — gitignore-style rules (defaults skip `target`,
  `node_modules`, `.git`, `*.log`, `*.tmp`), editable in-app.
- **HMAC-signed baseline** — with a key set, `.phosphor.json` is signed with
  HMAC-SHA256, verified in constant time. An attacker who edits a file *and*
  rewrites the baseline still can't forge a valid signature without the key.
  *Quis custodiet ipsos custodes* — who watches the watchman.
- **Desktop alerts** — native notification when changes are detected while
  guarding, so it works as an unattended background monitor.
- **SIEM export** — findings as structured JSON or CEF (ArcSight) for a SOC pipeline.

## Why SHA-256 and not a timestamp?

Modification times lie — they're forgeable, preserved by `cp -p`, resettable by
an attacker who wants a change to pass unnoticed. A content hash can't: change
one byte and the digest changes. That's the whole premise of a FIM, and the same
tamper-evidence primitive behind hash-chained audit logs and blockchains.

## Tech

Rust · eframe/egui (native GUI, amber-CRT theme) · sha2 · hmac · walkdir ·
notify (cross-platform FS events) · notify-rust (desktop alerts) · serde.
Cross-platform: `notify` maps to inotify (Linux), FSEvents (macOS) and
ReadDirectoryChanges (Windows).

## Building & running

Native desktop app — best run on the host OS. See **BUILD_WINDOWS.md** for a
native Windows build (recommended: fluid GPU rendering, native dialogs, and
notifications that fire while minimized).

    cargo run --release
    cargo test
    cargo clippy -- -D warnings

## Roadmap

- [ ] Argon2-derived key from a passphrase (currently the HMAC key is used directly)
- [ ] Multiple guarded folders in tabs
- [ ] Scheduled re-scans for headless operation

## License

MIT © Zoel Manchón
