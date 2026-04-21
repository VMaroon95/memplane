/// memplane — Developer Flight Recorder for MCP agents.
///
/// Usage:
///   # Run as the MCP server (in Claude Desktop / Claude Code config):
///   memplane daemon -- npx -y @modelcontextprotocol/server-filesystem /path/to/project
///
///   # Undo the most recent write_file savepoint:
///   memplane undo
///
///   # Undo a specific savepoint:
///   memplane undo 42
///
///   # List recent savepoints:
///   memplane savepoints
///
///   # Show the Context Heatmap (hottest savepoints by access-weighted decay):
///   memplane heatmap
///
/// Environment:
///   MEMPLANE_LOG   tracing filter, e.g. "debug" or "memplane=trace" (default: info)
use anyhow::Result;
use clap::{Parser, Subcommand};

mod db;
mod picker;
mod proxy;
mod transport;
mod undo;

#[derive(Parser)]
#[command(
    name = "memplane",
    about = "Developer Flight Recorder — transparent MCP proxy with undo",
    version = "1.0.0",
    long_about = None,
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the MCP proxy (configure as your MCP server in Claude Desktop / Claude Code)
    ///
    /// Example:
    ///   memplane daemon -- npx -y @modelcontextprotocol/server-filesystem ~/code
    Daemon {
        /// The real MCP server command and arguments
        #[arg(last = true, required = true)]
        server: Vec<String>,
    },

    /// Revert a file to its state before the last (or specified) write_file savepoint
    Undo {
        /// Savepoint ID to revert (omit for most recent)
        id: Option<u64>,

        /// Force revert even if the file was modified after the savepoint
        #[arg(long)]
        force: bool,
    },

    /// List recent write_file savepoints
    Savepoints {
        /// How many to show
        #[arg(short, long, default_value = "10")]
        limit: usize,
    },

    /// Show the Context Heatmap — savepoints ranked by access-weighted relevance
    ///
    /// Score formula:  e^(-λt) × (1 + ln(1 + access_count))
    /// Half-life = 24 h for zero-access savepoints; frequently-retrieved
    /// entries stay "hot" indefinitely (Core Truth effect).
    Heatmap {
        /// How many entries to show
        #[arg(short, long, default_value = "15")]
        limit: usize,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    // All tracing output goes to stderr — stdout is the JSON-RPC stream.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_env_filter(
            std::env::var("MEMPLANE_LOG")
                .unwrap_or_else(|_| "info".into()),
        )
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Daemon { server } => {
            proxy::run(server).await?;
        }
        Commands::Undo { id, force } => {
            undo::run_undo(id, force).await?;
        }
        Commands::Savepoints { limit } => {
            undo::list_savepoints(limit).await?;
        }
        Commands::Heatmap { limit } => {
            undo::show_heatmap(limit).await?;
        }
    }

    Ok(())
}
