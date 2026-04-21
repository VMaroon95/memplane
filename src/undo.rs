/// `memplane undo` — three-step safety check before reverting a file.
///
/// Standard path (full-file match):
///   Step 1 — Integrity:  sha256(disk) == post_hash?  If not → try chunk path.
///   Step 2 — Revert:     write pre_bytes back to disk.
///   Step 3 — Validate:   sha256(disk) == pre_hash?   If not, something is very wrong.
///
/// Chunk-level path (when Step 1 fails and --force is not set):
///   The file is split into 4 KB chunks.  If the user's manual edits and the
///   agent's changes occupy *different* chunks, memplane performs a surgical
///   revert: only the agent's chunks are replaced with their pre-write state,
///   and the user's edits are left untouched.  The result is reported as
///   PARTIAL_SUCCESS.  If the chunks overlap, the full-file error is shown.
///
/// --force skips Step 1 entirely for manual-edit scenarios.
use crate::{db, picker};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::HashSet;

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

fn short(h: &str) -> &str {
    &h[..16.min(h.len())]
}

/// Compute a quick diff summary: "+N lines / -M lines" between pre and post.
fn diff_stats(pre: &[u8], post: Option<&[u8]>) -> String {
    let post = match post {
        Some(p) => p,
        None => return "pending…".into(),
    };
    let pre_lines: HashSet<&[u8]> = pre.split(|&b| b == b'\n').collect();
    let post_lines: HashSet<&[u8]> = post.split(|&b| b == b'\n').collect();

    let added: usize = post_lines.difference(&pre_lines).count();
    let removed: usize = pre_lines.difference(&post_lines).count();
    format!("+{} / -{}", added, removed)
}

/// Format a timestamp as "HH:MM:SS" (drop the date — savepoints are typically same-session).
fn fmt_time(ts: &str) -> &str {
    if ts.len() >= 19 { &ts[11..19] } else { ts }
}

/// Shorten a file path to the last N characters, prefixed with "…".
fn short_path(path: &str, max: usize) -> String {
    if path.len() <= max {
        path.to_string()
    } else {
        format!("…{}", &path[path.len() - (max - 1)..])
    }
}

// ─── Chunk-level validation ──────────────────────────────────────────────────

const CHUNK_SIZE: usize = 4096; // 4 KB

/// Returns the set of chunk indices where `a` and `b` differ.
/// Chunks beyond the shorter slice are always considered changed.
fn differing_chunks(a: &[u8], b: &[u8]) -> HashSet<usize> {
    let max_chunks = (a.len().max(b.len()) + CHUNK_SIZE - 1) / CHUNK_SIZE;
    (0..max_chunks)
        .filter(|&i| {
            let start = i * CHUNK_SIZE;
            let ac = &a[start.min(a.len())..((start + CHUNK_SIZE).min(a.len()))];
            let bc = &b[start.min(b.len())..((start + CHUNK_SIZE).min(b.len()))];
            ac != bc
        })
        .collect()
}

/// Outcome of a chunk-level partial revert.
enum ChunkRevertResult {
    /// Chunks don't overlap — surgical revert succeeded, `Vec<u8>` is the new content.
    Partial(Vec<u8>, usize, usize), // (bytes, agent_chunks, user_chunks)
    /// Chunks overlap — cannot safely revert without losing user edits.
    Conflict(usize), // number of conflicting chunks
}

/// Attempt a surgical chunk-level revert.
///
/// - `pre`     : content before the agent's write (what we want to restore for agent chunks)
/// - `post`    : content after the agent's write   (what we expected on disk)
/// - `current` : what is actually on disk now       (contains the user's edits)
fn chunk_revert(pre: &[u8], post: &[u8], current: &[u8]) -> ChunkRevertResult {
    let agent_changed = differing_chunks(pre, post);     // chunks the agent touched
    let user_changed  = differing_chunks(post, current); // chunks the user touched

    let conflicts: HashSet<usize> = agent_changed.intersection(&user_changed).copied().collect();

    if !conflicts.is_empty() {
        return ChunkRevertResult::Conflict(conflicts.len());
    }

    // No overlap — reconstruct: use `pre` for agent chunks, `current` elsewhere
    let max_chunks = (pre.len().max(current.len()) + CHUNK_SIZE - 1) / CHUNK_SIZE;
    let mut result: Vec<u8> = Vec::with_capacity(current.len());

    for i in 0..max_chunks {
        let start = i * CHUNK_SIZE;
        if agent_changed.contains(&i) {
            // Revert the agent's chunk to its pre-write state
            let end = (start + CHUNK_SIZE).min(pre.len());
            if start < pre.len() {
                result.extend_from_slice(&pre[start..end]);
            }
        } else {
            // Preserve the current (potentially user-edited) chunk
            let end = (start + CHUNK_SIZE).min(current.len());
            if start < current.len() {
                result.extend_from_slice(&current[start..end]);
            }
        }
    }

    ChunkRevertResult::Partial(result, agent_changed.len(), user_changed.len())
}

// ─── Main undo logic ─────────────────────────────────────────────────────────

pub async fn run_undo(id: Option<u64>, force: bool) -> Result<()> {
    // ── Picker when no ID given ───────────────────────────────────────────────
    let resolved_id: Option<u64> = if id.is_none() {
        let rows = db::list(20).context("Failed to read savepoints")?;

        if rows.is_empty() {
            println!("No savepoints yet.");
            println!("Run `memplane daemon -- <mcp-server>` to start recording.");
            return Ok(());
        }

        if rows.len() == 1 {
            Some(rows[0].id)
        } else {
            let items: Vec<String> = rows
                .iter()
                .map(|r| {
                    let pre_bytes = db::base64_decode(&r.pre_b64);
                    let post_bytes = r.post_b64.as_deref().map(db::base64_decode);
                    let stats = diff_stats(&pre_bytes, post_bytes.as_deref());
                    let flag = if r.flagged { "⚠" } else { " " };
                    format!(
                        "#{:<3}  {}  {:42}  {:>10}  {} rel:{:.0}%",
                        r.id,
                        fmt_time(&r.ts),
                        short_path(&r.file_path, 42),
                        stats,
                        flag,
                        r.decay_factor * 100.0,
                    )
                })
                .collect();

            let header = "  Which savepoint would you like to revert? (↑↓ or j/k, Enter to confirm, q to cancel)";
            match picker::pick(header, &items) {
                Ok(Some(idx)) => Some(rows[idx].id),
                Ok(None) => {
                    println!("Cancelled.");
                    return Ok(());
                }
                Err(_) => {
                    eprintln!("(not a tty — reverting most recent savepoint)");
                    Some(rows[0].id)
                }
            }
        }
    } else {
        id
    };

    // ── Load the savepoint ───────────────────────────────────────────────────
    let sp = db::get_savepoint(resolved_id)
        .context("No savepoints found.\n\nRun a session with `memplane daemon -- <server>` first.")?;

    println!("Savepoint #{} — {}", sp.id, &sp.ts[..19.min(sp.ts.len())]);
    println!("  File    : {}", sp.file_path);
    if let Some(ref h) = sp.git_hash {
        println!("  Git     : {}", &h[..8.min(h.len())]);
    }
    println!("  Pre     : {}…", short(&sp.pre_hash));
    if let Some(ref h) = sp.post_hash {
        println!("  Post    : {}…", short(h));
    }
    println!("  Access  : ×{}   Relevance: {:.0}%", sp.access_count,
             db::compute_decay(&sp.ts, sp.access_count) * 100.0);
    if sp.flagged {
        println!("  ⚠ WARN  : DenyList matched this savepoint");
    }
    println!();

    // ── Step 1: Integrity check ───────────────────────────────────────────────
    let current = tokio::fs::read(&sp.file_path)
        .await
        .with_context(|| format!("Cannot read {}\n\nMake sure the file still exists.", sp.file_path))?;

    let current_hash = sha256_hex(&current);
    let pre_bytes = db::base64_decode(&sp.pre_b64);

    if let Some(ref expected_post) = sp.post_hash {
        if current_hash != *expected_post {
            if force {
                println!("⚠  Hash mismatch — reverting anyway (--force).");
            } else {
                // ── Chunk-level fallback ──────────────────────────────────────
                let post_bytes = sp.post_b64
                    .as_deref()
                    .map(db::base64_decode)
                    .unwrap_or_default();

                match chunk_revert(&pre_bytes, &post_bytes, &current) {
                    ChunkRevertResult::Partial(patched, agent_n, user_n) => {
                        println!("⚡ PARTIAL_SUCCESS — Intelligent State Conflict Resolution");
                        println!("   Agent touched {} chunk(s), you edited {} chunk(s) — no overlap.",
                                 agent_n, user_n);
                        println!("   Reverting only the agent's sections; your edits are preserved.\n");

                        tokio::fs::write(&sp.file_path, &patched)
                            .await
                            .with_context(|| format!("Failed to write patched content to {}", sp.file_path))?;

                        // Bump access count — this was a successful (partial) retrieval
                        if let Err(e) = db::increment_access(sp.id) {
                            tracing::warn!("Could not increment access count for #{}: {}", sp.id, e);
                        }

                        println!("✓ Partial revert complete: {}", sp.file_path);
                        println!("  (run `memplane undo {} --force` to overwrite everything)", sp.id);
                        return Ok(());
                    }
                    ChunkRevertResult::Conflict(n) => {
                        bail!(
                            "Hash mismatch on {}\n\
                             \n\
                             Expected (post-write) : {}…\n\
                             Found    (on disk)    : {}…\n\
                             \n\
                             Chunk analysis: {} chunk(s) were modified by both the agent and you.\n\
                             A safe partial revert is not possible — the changes overlap.\n\
                             \n\
                             Options:\n  \
                               --force    Revert the whole file, discarding your manual edits\n  \
                               (none)     Cancel and leave the file as-is",
                            sp.file_path,
                            short(expected_post),
                            short(&current_hash),
                            n,
                        );
                    }
                }
            }
        }
    }

    // ── Step 2: Full revert ───────────────────────────────────────────────────
    tokio::fs::write(&sp.file_path, &pre_bytes)
        .await
        .with_context(|| format!("Failed to write reverted content to {}", sp.file_path))?;

    // ── Step 3: Validate ─────────────────────────────────────────────────────
    let reverted = tokio::fs::read(&sp.file_path).await?;
    let reverted_hash = sha256_hex(&reverted);

    if reverted_hash != sp.pre_hash {
        bail!(
            "Revert validation FAILED for {}\n\
             \n\
             Expected (pre-write) : {}…\n\
             Found    (on disk)   : {}…\n\
             \n\
             The file may be in an inconsistent state. Check {} manually.\n\
             The original pre-write bytes are still in savepoint #{} in ~/.memplane/savepoints.jsonl",
            sp.file_path,
            short(&sp.pre_hash),
            short(&reverted_hash),
            sp.file_path,
            sp.id,
        );
    }

    // ── Bump access count — successful full revert ────────────────────────────
    if let Err(e) = db::increment_access(sp.id) {
        tracing::warn!("Could not increment access count for #{}: {}", sp.id, e);
    }

    println!("✓ Reverted {} → savepoint #{}", sp.file_path, sp.id);
    if pre_bytes.is_empty() {
        println!("  (file was new at capture time — it has been emptied)");
    }
    Ok(())
}

// ─── savepoints list ─────────────────────────────────────────────────────────

pub async fn list_savepoints(limit: usize) -> Result<()> {
    let rows = db::list(limit).context("Failed to read savepoints")?;

    if rows.is_empty() {
        println!("No savepoints yet.");
        println!("Run a session with `memplane daemon -- <mcp-server>` to start recording.");
        return Ok(());
    }

    let w = 40usize;
    println!(
        "{:<4}  {:<19}  {:<w$}  {:<10}  {:>6}  {:<3}  {}",
        "ID", "Timestamp", "File", "Status", "Rel%", "Acc", "Pre hash"
    );
    println!("{}", "─".repeat(4 + 2 + 19 + 2 + w + 2 + 10 + 2 + 6 + 2 + 3 + 2 + 16));

    for row in rows {
        let status = if row.post_hash.is_some() { "sealed" } else { "pending" };
        let file = short_path(&row.file_path, w);
        let flag = if row.flagged { "⚠" } else { "" };
        println!(
            "{:<4}  {:<19}  {:<w$}  {:<10}  {:>5.0}%  {:>3}  {}  {}…",
            row.id,
            &row.ts[..19.min(row.ts.len())],
            file,
            status,
            row.decay_factor * 100.0,
            row.access_count,
            flag,
            short(&row.pre_hash),
        );
    }
    Ok(())
}

// ─── Context heatmap ─────────────────────────────────────────────────────────

/// Bar width for the heatmap visualization (max score mapped to this many chars).
const BAR_MAX: usize = 30;

pub async fn show_heatmap(limit: usize) -> Result<()> {
    let rows = db::heatmap(limit).context("Failed to read savepoints")?;

    if rows.is_empty() {
        println!("No savepoints yet — nothing to heat.");
        return Ok(());
    }

    let max_score = rows.first().map(|r| r.decay_factor).unwrap_or(1.0).max(0.001);

    println!("Context Heatmap — top {} savepoints by access-weighted relevance", rows.len());
    println!("  formula: e^(-λt) × (1 + ln(1 + access_count))   [half-life = 24 h]\n");

    // Header
    println!(
        "  {:<4}  {:>6}  {:>3}  {:<30}  {}",
        "ID", "Score", "Acc", "Relevance", "File"
    );
    println!("  {}", "─".repeat(4 + 2 + 6 + 2 + 3 + 2 + 30 + 2 + 45));

    for row in &rows {
        let score = row.decay_factor;
        let bar_len = ((score / max_score) * BAR_MAX as f32).round() as usize;

        // Heat colour: hot = bright red/yellow, cold = dim blue
        let bar_char = if score / max_score > 0.75 {
            "\x1b[1;31m█\x1b[0m" // bright red
        } else if score / max_score > 0.40 {
            "\x1b[1;33m█\x1b[0m" // yellow
        } else {
            "\x1b[2;34m░\x1b[0m" // dim blue
        };

        let bar: String = bar_char.repeat(bar_len);
        // Pad to BAR_MAX visual chars (each coloured char is actually longer in bytes)
        let padding = BAR_MAX.saturating_sub(bar_len);
        let padded_bar = format!("{}{}", bar, " ".repeat(padding));

        let flag = if row.flagged { " ⚠" } else { "" };
        println!(
            "  #{:<3}  {:>5.2}  {:>3}×  {}  {}{}",
            row.id,
            score,
            row.access_count,
            padded_bar,
            short_path(&row.file_path, 45),
            flag,
        );
    }

    println!();
    println!("  🔴 hot (>75% of peak)   🟡 warm (40-75%)   🔵 cold (<40%)");
    Ok(())
}
