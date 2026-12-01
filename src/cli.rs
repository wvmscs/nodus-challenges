use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(about = "A nostr relay written in Rust", author = env!("CARGO_PKG_AUTHORS"), version = env!("CARGO_PKG_VERSION"))]
pub struct CLIArgs {
    #[arg(
        short,
        long,
        help = "Use the <directory> as the location of the database",
        required = false
    )]
    pub db: Option<String>,
    #[arg(
        short,
        long,
        help = "Use the <file name> as the location of the config file",
        required = false
    )]
    pub config: Option<String>,
    /// Without a command: the relay.
    #[command(subcommand)]
    pub cmd: Option<Cmd>,
}

/// Commands for the administrator.
#[derive(Subcommand)]
pub enum Cmd {
    /// Nostr keys.
    Key {
        #[command(subcommand)]
        cmd: KeyCmd,
    },
}

/// Commands on keys.
#[derive(Subcommand)]
pub enum KeyCmd {
    /// Makes a key pair and shows it (nsec, npub and hex). Nothing is kept: the
    /// administrator writes it where it is used (config.toml, environment).
    Generate,
    /// Shows a public key (npub or hex) in both forms.
    Show { key: String },
}
