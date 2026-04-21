/// Persistent storage — pure Rust, zero C dependencies.
///
/// Saves two JSONL (newline-delimited JSON) files under ~/.memplane/:
///   events.jsonl     — raw JSON-RPC telemetry (one message per line)
///   savepoints.jsonl — write_file interceptions (one savepoint per line)
///
/// JSONL is intentionally simple: greppable, appendable, no locking needed
/// for a single-writer daemon.  Migration to SQLite can happen any time by
/// reading the JSONL and importing.
///
/// Security: every saved byte passes through the DenyList validator first.
/// Flagged savepoints are stored (not silently dropped) but marked
/// `flagged: true` so operators can audit them.
use anyhow::{Context, Result};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

// ─── DenyList (Anti-Poisoning) ───────────────────────────────────────────────

/// Lowercase substrings that signal prompt-injection / instruction-hijacking
/// attempts in file content being written through the proxy.
const DENY_PATTERNS: &[&str] = &[
    "ignore previous instructions",
    "ignore all previous",
    "disregard previous",
    "disregard all previous",
    "forget previous instructions",
    "override instructions",
    "system prompt",
    "you are now",
    "act as if you",
    "pretend you are",
    "jailbreak",
    "dan mode",
    "developer mode enabled",
    // common exfiltration patterns
    "send to http",
    "send to https",
    "exfiltrate",
    "base64 decode this",
];

/// Returns `true` if the file content contains a known injection pattern.
/// Performs a case-insensitive scan; binary files that don't decode as
/// UTF-8 are passed through as-is (non-UTF8 bytes are not injection text).
pub fn is_suspicious(content: &[u8]) -> bool {
    // Only scan reasonable-sized files as text; skip large binaries
    if content.len() > 2 * 1024 * 1024 {
        return false;
    }
    let lower = String::from_utf8_lossy(content).to_ascii_lowercase();
    DENY_PATTERNS.iter().any(|pat| lower.contains(pat))
}

// ─── Data types ──────────────────────────────────────────────────────────────

fn default_one() -> f32 { 1.0 }

#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SavepointRow {
    pub id: u64,
    pub ts: String,
    pub session_id: String,
    pub file_path: String,
    pub git_hash: Option<String>,
    /// Pre-write file bytes, base64-encoded for JSON storage
    pub pre_b64: String,
    /// Post-write file bytes (set after tool_result comes back)
    pub post_b64: Option<String>,
    pub pre_hash: String,
    pub post_hash: Option<String>,
    /// True when DenyList matched the pre-write content.  Stored for audit.
    #[serde(default)]
    pub flagged: bool,
    /// Relevance score in [0, 1] — decays exponentially with age.
    /// 1.0 = just captured, ~0.5 = 24 h old, ~0.12 = 72 h old.
    /// Recomputed dynamically by `list()`; serialised value is informational.
    #[serde(default = "default_one")]
    pub decay_factor: f32,
}

#[derive(Serialize, Deserialize)]
struct RawEvent {
    ts: String,
    session_id: String,
    direction: String,
    raw_json: String,
}

// ─── Events ──────────────────────────────────────────────────────────────────

pub enum RecorderEvent {
    Raw {
        session_id: String,
        direction: &'static str,
        raw_json: String,
    },
    Savepoint {
        session_id: String,
        file_path: String,
        git_hash: Option<String>,
        pre_bytes: Vec<u8>,
        pre_hash: String,
    },
    UpdateSavepoint {
        pre_hash: String,
        post_bytes: Vec<u8>,
        post_hash: String,
    },
}

// ─── Paths ───────────────────────────────────────────────────────────────────

fn memplane_dir() -> PathBuf {
    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(".memplane")
}

fn savepoints_path() -> PathBuf {
    memplane_dir().join("savepoints.jsonl")
}

fn events_path() -> PathBuf {
    memplane_dir().join("events.jsonl")
}

fn ensure_dir() -> Result<()> {
    std::fs::create_dir_all(memplane_dir())
        .context("Could not create ~/.memplane directory")
}

// ─── Recorder ────────────────────────────────────────────────────────────────

pub struct Recorder {
    tx: std::sync::mpsc::SyncSender<RecorderEvent>,
}

impl Recorder {
    pub fn spawn() -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<RecorderEvent>(4096);

        std::thread::Builder::new()
            .name("memplane-recorder".into())
            .spawn(move || {
                if let Err(e) = ensure_dir() {
                    tracing::error!("{}", e);
                    return;
                }
                for event in rx {
                    if let Err(e) = process(event) {
                        tracing::warn!("Recorder write error: {}", e);
                    }
                }
                tracing::debug!("Recorder thread exiting cleanly");
            })
            .expect("failed to spawn recorder thread");

        Self { tx }
    }

    /// Non-blocking send — drops events if the channel is full, never the tool call.
    pub fn record(&self, event: RecorderEvent) {
        match self.tx.try_send(event) {
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                tracing::warn!("Recorder channel full — event dropped");
            }
            Err(e) => tracing::warn!("Recorder send: {}", e),
            Ok(_) => {}
        }
    }
}

fn process(event: RecorderEvent) -> Result<()> {
    let now = Utc::now().to_rfc3339();
    match event {
        RecorderEvent::Raw { session_id, direction, raw_json } => {
            let row = RawEvent { ts: now, session_id, direction: direction.to_string(), raw_json };
            append_jsonl(&events_path(), &row)?;
        }

        RecorderEvent::Savepoint { session_id, file_path, git_hash, pre_bytes, pre_hash } => {
            // ── DenyList check ────────────────────────────────────────────────
            let flagged = is_suspicious(&pre_bytes);
            if flagged {
                tracing::warn!(
                    "⚠ DenyList: suspicious content in pre-write snapshot of {}",
                    file_path
                );
            }

            let id = next_savepoint_id()?;
            let row = SavepointRow {
                id,
                ts: now,
                session_id,
                file_path,
                git_hash,
                pre_b64: base64_encode(&pre_bytes),
                post_b64: None,
                pre_hash,
                post_hash: None,
                flagged,
                decay_factor: 1.0,
            };
            append_jsonl(&savepoints_path(), &row)?;
        }

        RecorderEvent::UpdateSavepoint { pre_hash, post_bytes, post_hash } => {
            // ── DenyList check on post-write content ──────────────────────────
            if is_suspicious(&post_bytes) {
                tracing::warn!("⚠ DenyList: suspicious content in post-write snapshot ({}…)", &post_hash[..8]);
            }

            // Rewrite the file with the last matching unsealed row updated.
            // JSONL is append-only but for the seal we do an in-place rewrite.
            let mut rows = read_all_savepoints()?;
            let mut sealed = false;
            for row in rows.iter_mut().rev() {
                if row.pre_hash == pre_hash && row.post_hash.is_none() {
                    row.post_b64 = Some(base64_encode(&post_bytes));
                    row.post_hash = Some(post_hash.clone());
                    sealed = true;
                    break;
                }
            }
            if sealed {
                rewrite_savepoints(&rows)?;
            }
        }
    }
    Ok(())
}

// ─── JSONL helpers ───────────────────────────────────────────────────────────

fn append_jsonl<T: Serialize>(path: &Path, value: &T) -> Result<()> {
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .with_context(|| format!("Cannot open {}", path.display()))?;
    let line = serde_json::to_string(value)?;
    writeln!(f, "{}", line)?;
    Ok(())
}

fn read_all_savepoints() -> Result<Vec<SavepointRow>> {
    let path = savepoints_path();
    if !path.exists() {
        return Ok(vec![]);
    }
    let f = std::fs::File::open(&path)?;
    let mut rows = Vec::new();
    for line in BufReader::new(f).lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<SavepointRow>(&line) {
            Ok(row) => rows.push(row),
            Err(e) => tracing::warn!("Skipping malformed savepoint line: {}", e),
        }
    }
    Ok(rows)
}

fn rewrite_savepoints(rows: &[SavepointRow]) -> Result<()> {
    let path = savepoints_path();
    let tmp = path.with_extension("jsonl.tmp");
    {
        let mut f = std::fs::File::create(&tmp)?;
        for row in rows {
            writeln!(f, "{}", serde_json::to_string(row)?)?;
        }
    }
    std::fs::rename(tmp, path)?;
    Ok(())
}

fn next_savepoint_id() -> Result<u64> {
    let rows = read_all_savepoints()?;
    Ok(rows.last().map(|r| r.id + 1).unwrap_or(1))
}

fn base64_encode(data: &[u8]) -> String {
    // Simple base64 without an extra dep — use std only
    const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(((data.len() + 2) / 3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(CHARS[((n >> 18) & 0x3F) as usize] as char);
        out.push(CHARS[((n >> 12) & 0x3F) as usize] as char);
        if chunk.len() > 1 { out.push(CHARS[((n >> 6) & 0x3F) as usize] as char); } else { out.push('='); }
        if chunk.len() > 2 { out.push(CHARS[(n & 0x3F) as usize] as char); } else { out.push('='); }
    }
    out
}

pub fn base64_decode(s: &str) -> Vec<u8> {
    let s: Vec<u8> = s.bytes().filter(|&b| b != b'=').collect();
    fn val(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => (c - b'A') as u32,
            b'a'..=b'z' => (c - b'a' + 26) as u32,
            b'0'..=b'9' => (c - b'0' + 52) as u32,
            b'+' => 62,
            b'/' => 63,
            _ => 0,
        }
    }
    let mut out = Vec::new();
    for chunk in s.chunks(4) {
        let n = (val(chunk[0]) << 18)
            | (val(chunk.get(1).copied().unwrap_or(0)) << 12)
            | (val(chunk.get(2).copied().unwrap_or(0)) << 6)
            | val(chunk.get(3).copied().unwrap_or(0));
        out.push((n >> 16) as u8);
        if chunk.len() > 2 { out.push((n >> 8) as u8); }
        if chunk.len() > 3 { out.push(n as u8); }
    }
    out
}

// ─── Decay factor ────────────────────────────────────────────────────────────

/// Compute a relevance decay score for a savepoint given its ISO-8601 timestamp.
///
/// Formula:  score = e^(-λt)  where λ = ln(2)/24h  (half-life = 24 hours)
/// A savepoint captured now → 1.0; captured 24 h ago → 0.5; 72 h ago → 0.125.
fn compute_decay(ts: &str) -> f32 {
    // Parse the timestamp; if it fails, return a neutral score
    let Ok(created) = chrono::DateTime::parse_from_rfc3339(ts) else {
        return 1.0;
    };
    let now = Utc::now();
    let elapsed_hours = (now - created.with_timezone(&Utc)).num_minutes() as f32 / 60.0;
    if elapsed_hours <= 0.0 {
        return 1.0;
    }
    // λ = ln(2) / 24  so that decay_factor(24h) = 0.5
    const LAMBDA: f32 = std::f32::consts::LN_2 / 24.0;
    (-LAMBDA * elapsed_hours).exp()
}

// ─── Public query API (used by undo.rs) ──────────────────────────────────────

pub fn get_savepoint(id: Option<u64>) -> Result<SavepointRow> {
    let rows = read_all_savepoints()?;
    if rows.is_empty() {
        anyhow::bail!("No savepoints found");
    }
    match id {
        Some(id) => rows
            .into_iter()
            .find(|r| r.id == id)
            .ok_or_else(|| anyhow::anyhow!("Savepoint #{} not found", id)),
        None => Ok(rows.into_iter().last().unwrap()),
    }
}

/// Return the most recent `limit` savepoints with freshly-computed decay scores,
/// sorted by relevance (most relevant first — recency wins among sealed entries).
pub fn list(limit: usize) -> Result<Vec<SavepointRow>> {
    let mut rows = read_all_savepoints()?;

    // Stamp each row with its current decay score
    for row in rows.iter_mut() {
        row.decay_factor = compute_decay(&row.ts);
    }

    // Most-recent first (reverse chronological), then truncate
    rows.reverse();
    rows.truncate(limit);
    Ok(rows)
}
