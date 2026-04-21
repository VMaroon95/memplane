/// `memplane undo` — three-step safety check before reverting a file.
///
/// Step 1 — Integrity:  sha256(disk) == post_hash?  If not, warn and halt.
/// Step 2 — Revert:     write pre_bytes back to disk.
/// Step 3 — Validate:   sha256(disk) == pre_hash?   If not, something is very wrong.
///
/// --force skips step 1 for manual-edit scenarios.
use crate::{db, picker};
use anyhow::{bail, Context, Result};
use sha2::{Digest, Sha256};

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
    let pre_lines: std::collections::HashSet<&[u8]> =
        pre.split(|&b| b == b'\n').collect();
    let post_lines: std::collections::HashSet<&[u8]> =
        post.split(|&b| b == b'\n').collect();

    let added: usize = post_lines.difference(&pre_lines).count();
    let removed: usize = pre_lines.difference(&post_lines).count();
    format!("+{} / -{}", added, removed)
}

/// Format a timestamp as "HH:MM:SS" (drop the date — savepoints are typically same-session).
fn fmt_time(ts: &str) -> &str {
    // ts looks like "2026-04-21T10:24:33..."
    if ts.len() >= 19 {
        &ts[11..19]
    } else {
        ts
    }
}

/// Shorten a file path to the last N characters, prefixed with "…".
fn short_path(path: &str, max: usize) -> String {
    if path.len() <= max {
        path.to_string()
    } else {
        format!("…{}", &path[path.len() - (max - 1)..])
    }
}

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
            // Only one option — use it automatically
            Some(rows[0].id)
        } else {
            // Build picker items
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
                    // Not a real tty (piped/test) — fall back to most-recent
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
    println!("  File : {}", sp.file_path);
    if let Some(ref h) = sp.git_hash {
        println!("  Git  : {}", &h[..8.min(h.len())]);
    }
    println!("  Pre  : {}…", short(&sp.pre_hash));
    if let Some(ref h) = sp.post_hash {
        println!("  Post : {}…", short(h));
    }
    println!();

    // ── Step 1: Integrity check ───────────────────────────────────────────────
    let current = tokio::fs::read(&sp.file_path)
        .await
        .with_context(|| format!("Cannot read {}\n\nMake sure the file still exists.", sp.file_path))?;

    let current_hash = sha256_hex(&current);

    if let Some(ref expected_post) = sp.post_hash {
        if current_hash != *expected_post {
            if force {
                println!("⚠  Hash mismatch — reverting anyway (--force).");
            } else {
                bail!(
                    "Hash mismatch on {}\n\
                     \n\
                     Expected (post-write) : {}…\n\
                     Found    (on disk)    : {}…\n\
                     \n\
                     The file was modified after the savepoint was captured.\n\
                     This usually means you edited it manually or another process wrote to it.\n\
                     \n\
                     Options:\n  \
                       --force    Revert anyway, discarding changes since the savepoint\n  \
                       (none)     Cancel and leave the file as-is",
                    sp.file_path,
                    short(expected_post),
                    short(&current_hash),
                );
            }
        }
    }

    // ── Step 2: Revert ───────────────────────────────────────────────────────
    let pre_bytes = db::base64_decode(&sp.pre_b64);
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

    println!("✓ Reverted {} → savepoint #{}", sp.file_path, sp.id);
    if pre_bytes.is_empty() {
        println!("  (file was new at capture time — it has been emptied)");
    }
    Ok(())
}

pub async fn list_savepoints(limit: usize) -> Result<()> {
    let rows = db::list(limit).context("Failed to read savepoints")?;

    if rows.is_empty() {
        println!("No savepoints yet.");
        println!("Run a session with `memplane daemon -- <mcp-server>` to start recording.");
        return Ok(());
    }

    let w = 42usize;
    println!(
        "{:<4}  {:<19}  {:<w$}  {:<10}  {:<6}  {:<5}  {}",
        "ID", "Timestamp", "File", "Status", "Rel%", "Flag", "Pre hash"
    );
    println!("{}", "─".repeat(4 + 2 + 19 + 2 + w + 2 + 10 + 2 + 6 + 2 + 5 + 2 + 16));

    for row in rows {
        let status = if row.post_hash.is_some() { "sealed" } else { "pending" };
        let file = short_path(&row.file_path, w);
        let flag = if row.flagged { "⚠ WARN" } else { "" };
        println!(
            "{:<4}  {:<19}  {:<w$}  {:<10}  {:>5.0}%  {:<5}  {}…",
            row.id,
            &row.ts[..19.min(row.ts.len())],
            file,
            status,
            row.decay_factor * 100.0,
            flag,
            short(&row.pre_hash),
        );
    }
    Ok(())
}
