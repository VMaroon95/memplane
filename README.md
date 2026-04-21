# memplane

**Developer Flight Recorder for MCP agents** — a zero-dependency, transparent
proxy that captures every file write made by an AI coding assistant, lets you
diff and browse those writes interactively, and reverts them in three
checksum-verified steps.

```
┌─────────────┐   JSON-RPC stdio   ┌────────────┐   JSON-RPC stdio   ┌─────────────┐
│ Claude Code │ ──────────────────▶│  memplane  │──────────────────▶ │  MCP server │
│  (host)     │ ◀─────────────────│  (proxy)   │◀─────────────────  │  (e.g. fs)  │
└─────────────┘                    └────────────┘                    └─────────────┘
                                         │
                              pre/post snapshots
                                         │
                              ~/.memplane/savepoints.jsonl
```

---

## Features

| Feature | Detail |
|---|---|
| **Zero dependencies at runtime** | Fully static musl binary — ships as a single file, runs anywhere with a Linux kernel |
| **Atomic savepoints** | File content captured *before* the write with a shared `flock`, sealed with the post-write hash on tool_result |
| **SHA-256 integrity chain** | pre_hash → disk → post_hash verified at every undo step |
| **Interactive undo picker** | Arrow-key TUI (`↑↓ / j/k`, `1-9`, Enter, `q`) — works even when stdout is piped |
| **DenyList anti-poisoning** | Savepoints are scanned for prompt-injection patterns before storage; flagged rows are marked `flagged: true` for audit |
| **Relevance decay** | Every savepoint carries a `decay_factor` (half-life = 24 h) so the list naturally surfaces recent work |
| **Git-aware** | Records the commit hash at capture time for point-in-time correlation |
| **JSONL storage** | Append-only, `grep`-friendly, zero schema migration |

---

## Installation

### Pre-built binaries (recommended)

Every tagged release ships a fully static, distro-agnostic binary built by
GitHub Actions.  No installer, no package manager, no shared libraries:

```bash
# Linux aarch64 (Apple Silicon VMs, AWS Graviton, Raspberry Pi 5)
curl -Lo memplane https://github.com/your-username/memplane/releases/latest/download/memplane-aarch64-linux
sha256sum -c memplane-aarch64-linux.sha256   # verify before running
chmod +x memplane && sudo mv memplane /usr/local/bin/

# Linux x86_64 (Intel / AMD)
curl -Lo memplane https://github.com/your-username/memplane/releases/latest/download/memplane-x86_64-linux
chmod +x memplane && sudo mv memplane /usr/local/bin/
```

### Build from source

The build is fully reproducible — given the same `Cargo.lock`, the same binary
is produced on any machine with a Rust stable toolchain:

```bash
# Fully static aarch64 binary (musl — no libc dependency)
cargo build --release --target aarch64-unknown-linux-musl

# x86_64
cargo build --release --target x86_64-unknown-linux-musl
```

The resulting binary has **no shared-library dependencies** and runs on any
Linux kernel ≥ 3.2 without installing anything else:

```
$ ldd target/aarch64-unknown-linux-musl/release/memplane
        not a dynamic executable
$ file target/aarch64-unknown-linux-musl/release/memplane
memplane: ELF 64-bit LSB executable, ARM aarch64, statically linked, stripped
```

### CI / CD

Every push runs `cargo build --release --target x86_64-unknown-linux-musl`
followed by a static-linkage gate (`ldd … | grep "not a dynamic"`) and
`cargo clippy -- -D warnings`.  Tagging `v*` triggers the release workflow,
which cross-compiles for both `aarch64` and `x86_64`, attaches the binaries
and their `sha256` checksums to a GitHub Release automatically.

See [`.github/workflows/`](.github/workflows/) for the full pipeline.

---

## Usage

### 1. Start the proxy (in your MCP config)

Replace your existing MCP server entry with memplane wrapping it:

```json
{
  "mcpServers": {
    "filesystem": {
      "command": "memplane",
      "args": ["daemon", "--", "npx", "-y",
               "@modelcontextprotocol/server-filesystem", "/path/to/project"]
    }
  }
}
```

### 2. List savepoints

```
$ memplane savepoints
ID    Timestamp            File                                        Status      Rel%   Flag  Pre hash
─────────────────────────────────────────────────────────────────────────────────────────────────────────
42    2026-04-21T10:24:33  …rc/main.rs                                 sealed       98%         a1b2c3d4e5f6…
41    2026-04-21T09:15:01  …rc/db.rs                                   sealed       99%         deadbeefcafe…
40    2026-04-20T23:41:17  ….env                                       sealed       52%  ⚠ WARN  0011223344556…
```

The `⚠ WARN` flag means the DenyList matched a pattern in that file's content.

### 3. Undo

```bash
# Interactive picker — choose from the last 20 savepoints
memplane undo

# Revert a specific savepoint by ID
memplane undo 42

# Force-revert even if the file was modified after the savepoint
memplane undo 42 --force
```

---

## Architecture

### Proxy loop (`proxy.rs`)

```
tokio::select! {
    host → server:
        1. Log to recorder (non-blocking try_send)
        2. If tools/call write_file:
           a. flock LOCK_SH on the target file   ← FileLock
           b. Read pre-write bytes
           c. Release flock
           d. Send RecorderEvent::Savepoint
        3. Forward message to server

    server → host:
        1. Log to recorder
        2. If response matches a pending write:
           a. Read post-write bytes
           b. Send RecorderEvent::UpdateSavepoint (seals the row)
        3. Forward message to host
}
```

Background tasks (stderr drain) live in a `tokio::task::JoinSet`.  
On shutdown: drop the recorder channel (thread drains + exits), await child, `JoinSet::shutdown()`.

### Recorder (`db.rs`)

A `std::sync::mpsc::sync_channel` queue feeds a dedicated OS thread.  
The proxy never waits on I/O — if the channel is full, the event is dropped
and a warning is logged.  Storage is two JSONL files:

- `~/.memplane/events.jsonl` — every raw JSON-RPC message (telemetry)
- `~/.memplane/savepoints.jsonl` — write-file interceptions

The `UpdateSavepoint` event performs an atomic rewrite (write-to-tmp,
`rename(2)`) to avoid corrupt JSONL on crash.

### Three-step undo (`undo.rs`)

```
Step 1  Integrity   sha256(disk) == post_hash?   (--force skips)
Step 2  Revert      write pre_bytes → disk
Step 3  Validate    sha256(disk) == pre_hash?
```

If step 3 fails, the user gets an actionable error pointing at the raw
savepoint bytes still in the JSONL — the file is never silently left corrupt.

### Interactive picker (`picker.rs`)

Zero external dependencies.  Opens `/dev/tty` directly (separate read and
write handles) so the TUI renders correctly even when `stdout` is piped to
`less` or `jq`.  Terminal raw mode via direct `ioctl(TCGETS/TCSETS)` syscalls
— no `libc` crate, no `termios` crate.

---

## Security model

### DenyList (Anti-Poisoning)

Every pre-write snapshot is scanned for known prompt-injection phrases before
it enters the JSONL store.  Patterns include:

- `ignore previous instructions` / `override instructions`
- `system prompt` / `you are now` / `act as if you`
- `jailbreak` / `dan mode` / `developer mode enabled`
- Exfiltration signals: `send to http`, `exfiltrate`, `base64 decode this`

A match sets `flagged: true` on the row.  The savepoint is **still stored**
(not silently dropped) so operators can audit it with `memplane savepoints`.
The tracing subscriber emits a `WARN`-level log entry.

### FileLock (Ghost Write Prevention)

Before reading the pre-write file content, memplane acquires a POSIX advisory
shared lock (`flock(2)` `LOCK_SH | LOCK_NB`).  This prevents a concurrent
process holding an exclusive lock from writing while we read, eliminating the
ghost-write race where two parallel tool calls capture the same pre-state.
The lock is non-blocking: if contended, memplane logs a debug message and
proceeds — the proxy never stalls a live MCP session.

### Integrity chain

```
capture time:  sha256(disk) == pre_hash
undo time:     sha256(disk) == post_hash   (or --force)
post-revert:   sha256(disk) == pre_hash    (always validated)
```

Any break in the chain produces a human-readable error with the exact hash
mismatch and actionable options — never silent data loss.

---

## The Build War Story: Extracting crt1.o from a .deb on a Diskless VM

*Or: why your beautifully-compiled binary segfaults before `main()` even runs.*

Building a zero-dependency Rust binary for `aarch64-unknown-linux-musl` on
a fresh container is straightforward.  Building a *GNU* binary on the same
machine — where the only C toolchain is the Rust-bundled `rust-lld` — is not.

The symptom was a clean SIGSEGV at process start, before any Rust code ran.
`readelf -h` on the produced binary showed entry point `0x0`.  There was no
`_start` symbol.  `readelf -l` showed no `PT_INTERP` program header.

**Root cause:** When `gcc` links a dynamic binary it automatically:

1. Injects `-dynamic-linker /lib/ld-linux-aarch64.so.1` → creates `PT_INTERP`
2. Prepends `crt1.o crti.o` and appends `crtn.o` → provides `_start`, `_init`, `_fini`

`rust-lld -flavor gnu` does neither.  Without `PT_INTERP` the kernel executes
the ELF directly, skipping `ld.so` entirely.  RELA relocations in `.init_array`
are never applied, leaving all constructor function pointers as `NULL`.  The
first constructor call jumps to `0x0` → `SIGSEGV`.

**Fix:** The project's custom `/tmp/cc` linker wrapper was updated to:

```python
args += ["-dynamic-linker", "/lib/ld-linux-aarch64.so.1"]
args += [Scrt1_o, crti_o]          # prepend
# ... original args ...
args += [crtn_o]                   # append
```

The CRT `.o` files came from `libc6-dev_2.36_arm64.deb`, extracted entirely in
Python (no `dpkg`, no `ar`, no `bsdtar`):

```python
# .deb = ar archive → data.tar.xz → lzma decompress → tarfile.extractall
import ar, lzma, tarfile
```

The musl target was unaffected because `rustlib/.../self-contained/` already
ships its own CRT objects; the wrapper detects `self-contained/crt` in the
argument list and skips the glibc CRT injection.

Total investigation time: one very long session.  The ELF spec is unforgiving.

---

## Elite v1.0 — Three Surgical Improvements

### 1. Access-Weighted Decay (`db.rs`)

Pure time-decay has a "cold boot" problem: take a weekend off and Monday morning
all your savepoints have decayed to irrelevance, even the ones that describe your
core project structure.

The decay formula was upgraded to:

```
score = e^(-λt) × (1 + ln(1 + access_count))
```

`access_count` is incremented on every successful undo retrieval.  At zero
accesses the formula reduces to pure time-decay (half-life 24 h).  With each
retrieval the boost factor grows: 1×, 1.69×, 2.10×, 2.39×, 2.61×…  A savepoint
retrieved three times has its effective half-life stretched from 24 h to ~57 h.
Frequently-used "Core Truth" entries stay hot indefinitely; one-off debug
sessions fade within hours.

`increment_access(id)` does an atomic JSONL rewrite (tmp + rename) so no access
event is ever lost on crash.

### 2. Chunk-Level Validation / Partial Undo (`undo.rs`)

When a full-file hash mismatch is detected (the user edited the file after the
savepoint), memplane now performs a 4 KB chunk analysis before giving up:

```
agent_changed = differing_chunks(pre, post)    // what the agent wrote
user_changed  = differing_chunks(post, current) // what you edited manually
```

If `agent_changed ∩ user_changed = ∅`, a surgical revert is performed: only the
agent's chunks are replaced with their pre-write state; all user-edited chunks
are left untouched.  The result is reported as **PARTIAL_SUCCESS**.

```
⚡ PARTIAL_SUCCESS — Intelligent State Conflict Resolution
   Agent touched 3 chunk(s), you edited 1 chunk(s) — no overlap.
   Reverting only the agent's sections; your edits are preserved.
```

If the chunks overlap, the original conflict error is shown with the exact count
of conflicting chunks.

### 3. Context Heatmap (`memplane heatmap`)

```
Context Heatmap — top 15 savepoints by access-weighted relevance
  formula: e^(-λt) × (1 + ln(1 + access_count))   [half-life = 24 h]

  ID    Score  Acc  Relevance                       File
  ──────────────────────────────────────────────────────────
  #42    2.39   3×  ██████████████████████████████  src/main.rs
  #38    1.19   1×  ████████████████                src/db.rs
  #35    0.50   0×  ███████                         src/proxy.rs ⚠

🔴 hot (>75% of peak)   🟡 warm (40-75%)   🔵 cold (<40%)
```

Renders directly to stdout with ANSI heat colours.  Colour-blind friendly
fallback: score and access count are always shown numerically.

---

## Portfolio Entry

**memplane — Developer Flight Recorder for MCP agents**  
*Rust · musl · zero-dependency · aarch64 · systems programming*

AI coding assistants are powerful but opaque: they write files faster than
humans can review, and there is no undo button.  memplane is a transparent
JSON-RPC proxy that sits between Claude Code and any MCP filesystem server,
capturing an atomic snapshot of every file *before* it is overwritten and
verifying the write with a SHA-256 integrity chain after.

The technical surface is deliberately minimal.  The binary is fully static
(musl, ~1.8 MB), ships as a single file, and runs on any Linux kernel without
a package manager.  Storage is append-only JSONL — readable with `grep`,
importable into any database, never locked behind a proprietary format.  There
are no runtime C library dependencies; raw `ioctl` syscalls replace `termios`,
`flock(2)` replaces an advisory-locking crate, and a 40-line base64 codec
replaces a dependency.

Security is layered.  A DenyList scanner inspects every pre-write snapshot for
prompt-injection patterns — strings like `ignore previous instructions` or
`exfiltrate` — and flags matching rows for operator audit without silently
dropping them.  A non-blocking `flock LOCK_SH` around the read window closes
the ghost-write race where two parallel tool calls could capture identical
pre-state.  The three-step undo sequence (integrity check → revert → validate)
ensures the file is never left in a silently corrupt state.

The interactive undo picker renders an arrow-key TUI directly to `/dev/tty`
so it works correctly even when stdout is piped to `less`.  Savepoints carry
an exponential `decay_factor` (half-life 24 h) so the list naturally surfaces
recent work.

The hardest problem encountered was a multi-session SIGSEGV mystery: GNU
binaries linked with `rust-lld` had entry point `0x0` and no `PT_INTERP`
segment because the bundled linker does not inject CRT startup files or the
dynamic-linker path the way `gcc` does.  The fix required extracting `crt1.o`
from a raw `.deb` archive in Python and patching the linker wrapper — an
education in ELF program headers that most engineers never need.

A subsequent iteration introduced Intelligent State Conflict Resolution: when
an undo is attempted and a hash mismatch is detected, the tool performs a 4 KB
chunk-level analysis to determine whether the user's manual edits and the
agent's changes occupy *different* regions of the file.  If they don't overlap,
a surgical partial revert is performed and the user's work is preserved — a
detail that elevates the tool from "safe" to "genuinely non-destructive."

---

## License

MIT
