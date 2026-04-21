/// The transparent MCP proxy — the heart of memplane.
///
/// Sits between the MCP host (Claude Code / Goose / etc.) and the real
/// MCP server.  Every message flows through a tokio::select! loop that:
///
///   1. Logs raw JSON-RPC telemetry to the recorder (non-blocking).
///   2. Intercepts `write_file` (and `create_file`) tool calls:
///      — acquires a shared advisory flock on the target file (FileLock)
///      — reads the file from disk BEFORE forwarding (the critical window)
///      — stores a savepoint in the JSONL recorder
///      — seals the savepoint once the tool_result comes back
///   3. Drains the child server's stderr to avoid pipe-full hangs.
///   4. Tracks all background tasks in a JoinSet for clean shutdown.
///
/// Proxy overhead: ~50–200µs per message (BufReader copy + try_send).
///
/// FileLock note
/// ─────────────
/// We use `flock(2)` LOCK_SH | LOCK_NB (non-blocking shared lock) around the
/// pre-write read.  A shared lock prevents another holder of an *exclusive*
/// lock from writing concurrently.  If the lock cannot be acquired (file busy)
/// we log a warning and proceed — the safety net is advisory, not a hard
/// barrier, so we never stall the MCP session.
use crate::db::{Recorder, RecorderEvent};
use crate::transport::{read_message, write_message};
use anyhow::Result;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::os::unix::io::AsRawFd;
use std::path::PathBuf;
use std::process::Stdio;
use tokio::io::BufReader;
use tokio::task::JoinSet;
use uuid::Uuid;

/// Tools whose writes we snapshot. Extend as needed.
const WRITE_TOOLS: &[&str] = &["write_file", "create_file"];

// ─── flock shim (no libc dep) ────────────────────────────────────────────────

const LOCK_SH: i32 = 1;
const LOCK_NB: i32 = 4;
const LOCK_UN: i32 = 8;

extern "C" {
    fn flock(fd: i32, operation: i32) -> i32;
}

struct FileLock(std::fs::File);

impl FileLock {
    /// Try to acquire a shared advisory lock on `path`.
    /// Returns `None` if the file doesn't exist (new file — nothing to lock)
    /// or if the lock would block (another writer holds it).
    fn try_shared(path: &str) -> Option<FileLock> {
        let file = std::fs::File::open(path).ok()?;
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_SH | LOCK_NB) };
        if rc == -1 {
            // Lock contended — log at caller site
            None
        } else {
            Some(FileLock(file))
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        unsafe { flock(self.0.as_raw_fd(), LOCK_UN); }
    }
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

fn db_path() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".memplane")
        .join("memplane.db")
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Extract the JSON-RPC id as a string key (handles both number and string ids).
fn msg_id(msg: &Value) -> Option<String> {
    match &msg["id"] {
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        _ => None,
    }
}

struct PendingWrite {
    file_path: String,
    pre_bytes: Vec<u8>,
    pre_hash: String,
    git_hash: Option<String>,
}

/// Intercept a potential write_file call.
/// Acquires a shared advisory lock, then reads the target file BEFORE the
/// proxy forwards the message to the server.
async fn intercept_write(msg: &Value) -> Option<PendingWrite> {
    if msg["method"].as_str()? != "tools/call" {
        return None;
    }
    let name = msg["params"]["name"].as_str()?;
    if !WRITE_TOOLS.contains(&name) {
        return None;
    }
    let file_path = msg["params"]["arguments"]["path"].as_str()?.to_string();

    // ── FileLock: shared advisory lock during the read window ─────────────
    // Prevents a concurrent exclusive-lock holder from writing while we read.
    // Non-blocking: if the lock is contended we warn and proceed anyway so
    // the MCP session is never stalled.
    let _lock = match FileLock::try_shared(&file_path) {
        Some(l) => {
            tracing::debug!("flock LOCK_SH acquired: {}", file_path);
            Some(l)
        }
        None => {
            // Could be new file (ENOENT) or contended (EWOULDBLOCK) — both benign
            tracing::debug!("flock LOCK_SH unavailable (new file or contended): {}", file_path);
            None
        }
    };

    // ── The critical window: read BEFORE the write reaches the server ──────
    let pre_bytes = tokio::fs::read(&file_path).await.unwrap_or_default(); // empty = new file
    let pre_hash = sha256_hex(&pre_bytes);

    // Lock is released here when _lock drops (end of scope)

    // Best-effort git hash (non-fatal if not in a repo)
    let git_hash = tokio::process::Command::new("git")
        .args(["rev-parse", "HEAD"])
        .current_dir(
            PathBuf::from(&file_path)
                .parent()
                .unwrap_or_else(|| std::path::Path::new(".")),
        )
        .output()
        .await
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(o.stdout.trim_ascii()).to_string());

    Some(PendingWrite { file_path, pre_bytes, pre_hash, git_hash })
}

pub async fn run(server_args: Vec<String>) -> Result<()> {
    let (cmd, args) = server_args
        .split_first()
        .ok_or_else(|| anyhow::anyhow!("No server command provided after --"))?;

    // ── First-boot welcome ────────────────────────────────────────────────
    let is_first_run = !db_path().parent().map(|p| p.exists()).unwrap_or(false);
    if is_first_run {
        eprintln!("memplane: first run — creating ~/.memplane/");
    }
    std::fs::create_dir_all(db_path().parent().unwrap_or(std::path::Path::new(".")))
        .ok();

    tracing::info!("memplane daemon starting");
    tracing::info!("  proxying: {} {}", cmd, args.join(" "));
    tracing::info!("  db:       {}", db_path().display());

    let session_id = Uuid::new_v4().to_string();
    let recorder = Recorder::spawn();

    // ── Spawn the real MCP server ─────────────────────────────────────────
    let mut child = tokio::process::Command::new(cmd)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;

    let child_stdin = child.stdin.take().expect("child stdin");
    let child_stdout = child.stdout.take().expect("child stdout");
    let child_stderr = child.stderr.take().expect("child stderr");

    // ── Background tasks tracked in a JoinSet ────────────────────────────
    // JoinSet gives us structured concurrency: we can await all tasks on
    // shutdown and get back any panics / errors they produced.
    let mut tasks: JoinSet<()> = JoinSet::new();

    // Drain child stderr (prevents pipe-full hangs)
    let cmd_name = cmd.to_string();
    tasks.spawn(async move {
        use tokio::io::AsyncBufReadExt;
        let mut lines = BufReader::new(child_stderr).lines();
        while let Ok(Some(line)) = lines.next_line().await {
            tracing::debug!("[{}] {}", cmd_name, line);
        }
        tracing::debug!("stderr drain task finished");
    });

    // ── Proxy streams ─────────────────────────────────────────────────────
    let mut host_rx = BufReader::new(tokio::io::stdin());
    let mut host_tx = tokio::io::stdout();
    let mut server_rx = BufReader::new(child_stdout);
    let mut server_tx = child_stdin;

    // Pending write_file calls keyed by JSON-RPC id
    let mut pending: HashMap<String, PendingWrite> = HashMap::new();

    tracing::info!("proxy loop running (session {})", &session_id[..8]);

    loop {
        tokio::select! {
            // ── Host → memplane → server ─────────────────────────────────
            result = read_message(&mut host_rx) => {
                let msg = match result? {
                    Some(m) => m,
                    None => { tracing::info!("Host closed connection"); break; }
                };

                // Non-blocking log — proxy never waits on the recorder
                recorder.record(RecorderEvent::Raw {
                    session_id: session_id.clone(),
                    direction: "host→server",
                    raw_json: msg.to_string(),
                });

                // Intercept write_file BEFORE forwarding
                if let Some(pw) = intercept_write(&msg).await {
                    tracing::info!(
                        "📸 savepoint: {} (pre={}…)",
                        pw.file_path,
                        &pw.pre_hash[..8]
                    );
                    recorder.record(RecorderEvent::Savepoint {
                        session_id: session_id.clone(),
                        file_path: pw.file_path.clone(),
                        git_hash: pw.git_hash.clone(),
                        pre_bytes: pw.pre_bytes.clone(),
                        pre_hash: pw.pre_hash.clone(),
                    });
                    if let Some(id) = msg_id(&msg) {
                        pending.insert(id, pw);
                    }
                }

                write_message(&mut server_tx, &msg).await?;
            }

            // ── Server → memplane → host ─────────────────────────────────
            result = read_message(&mut server_rx) => {
                let msg = match result? {
                    Some(m) => m,
                    None => { tracing::info!("Server closed connection"); break; }
                };

                recorder.record(RecorderEvent::Raw {
                    session_id: session_id.clone(),
                    direction: "server→host",
                    raw_json: msg.to_string(),
                });

                // Seal the savepoint when the write_file result arrives
                if let Some(id) = msg_id(&msg) {
                    if let Some(pw) = pending.remove(&id) {
                        match tokio::fs::read(&pw.file_path).await {
                            Ok(post_bytes) => {
                                let post_hash = sha256_hex(&post_bytes);
                                tracing::info!(
                                    "✓  sealed:    {} (post={}…)",
                                    pw.file_path,
                                    &post_hash[..8]
                                );
                                recorder.record(RecorderEvent::UpdateSavepoint {
                                    pre_hash: pw.pre_hash,
                                    post_bytes,
                                    post_hash,
                                });
                            }
                            Err(e) => {
                                tracing::warn!("Could not read post-write state for {}: {}", pw.file_path, e);
                            }
                        }
                    }
                }

                write_message(&mut host_tx, &msg).await?;
            }
        }
    }

    // ── Clean shutdown ────────────────────────────────────────────────────
    // 1. Drop recorder sender — the recorder thread drains its queue and exits
    drop(recorder);

    // 2. Wait for child MCP server to exit
    let _ = child.wait().await;

    // 3. Drain and join all background tasks
    tasks.shutdown().await;

    tracing::info!("session {} ended cleanly", &session_id[..8]);
    Ok(())
}
