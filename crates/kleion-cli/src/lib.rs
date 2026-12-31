#![forbid(unsafe_code)]

//! Kleion CLI (`kleion` / `kl`).

mod commands;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Args, Parser, Subcommand};

#[derive(Parser, Debug)]
#[command(
    name = "kleion",
    version,
    about = "Kleion encrypted password vault CLI (alias: kl)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Debug, Clone)]
pub struct AuthArgs {
    /// Path to 48-byte `.klkey` keyfile (required for Tier 2 keyfile vaults).
    #[arg(long)]
    pub keyfile: Option<PathBuf>,

    /// Read master password(s) from stdin instead of prompting TTY (one line per password).
    #[arg(long)]
    pub password_stdin: bool,

    /// Unlock using a Bech32m recovery key (read from stdin when combined with --password-stdin,
    /// otherwise prompted without echo).
    #[arg(long)]
    pub recovery: bool,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Create a new `.kleion` vault (Tier 1 or Tier 2 with keyfile).
    Init {
        /// Destination `.kleion` path.
        vault: PathBuf,
        /// Vault display name.
        #[arg(long, default_value = "Default")]
        name: String,
        /// Security tier (1 = password only, 2 = password + keyfile).
        #[arg(long, default_value_t = 1)]
        tier: u8,
        /// Keyfile path (required for --tier 2; generated if it does not exist).
        #[arg(long)]
        keyfile: Option<PathBuf>,
        /// Label for the initial keyfile slot.
        #[arg(long, default_value = "keyfile")]
        keyfile_label: String,
        /// Generate an optional Bech32m recovery key.
        #[arg(long)]
        recovery: bool,
        /// Use minimum compliant Argon2id parameters (32 MiB, t=1, p=1) for low-memory devices/tests.
        #[arg(long)]
        fast_kdf: bool,
        /// Read master password from stdin instead of interactive prompt.
        #[arg(long)]
        password_stdin: bool,
    },

    /// Generate a standalone 48-byte high-entropy `.klkey` keyfile.
    KeyfileGen {
        /// Output path for the new `.klkey` keyfile (refuses to overwrite existing files).
        output: PathBuf,
    },

    /// Unlock vault, run full integrity verification, and print vault metadata and keyslots.
    Info {
        vault: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
    },

    /// Unlock vault and verify header_mac, all row_digests, root_hash, and manifest_mac.
    Verify {
        vault: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
    },

    /// Add a new encrypted item to the vault.
    Add {
        vault: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
        /// Item title.
        #[arg(long)]
        title: String,
        /// Optional username field.
        #[arg(long)]
        username: Option<String>,
        /// Optional URL field.
        #[arg(long)]
        url: Option<String>,
        /// Optional notes field.
        #[arg(long)]
        notes: Option<String>,
        /// Additional key=value field (repeatable).
        #[arg(long = "field")]
        fields: Vec<String>,
        /// Tag (repeatable).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Prompt securely (or read next stdin line with --password-stdin) for the `password` secret.
        #[arg(long)]
        prompt_secret: bool,
    },

    /// List items stored in the vault (never prints secret fields).
    List {
        vault: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
        /// Include logically deleted tombstones.
        #[arg(long)]
        all: bool,
    },

    /// Decrypt and display a single item by 32-char hex UUID.
    Get {
        vault: PathBuf,
        /// 32-character hex item UUID.
        item_uuid: String,
        #[command(flatten)]
        auth: AuthArgs,
        /// Reveal sensitive secret fields (redacted by default).
        #[arg(long)]
        show_secrets: bool,
    },

    /// Update an existing item (archives previous revision to history with fresh DEK).
    Update {
        vault: PathBuf,
        /// 32-character hex item UUID.
        item_uuid: String,
        #[command(flatten)]
        auth: AuthArgs,
        /// New title (keeps existing if omitted).
        #[arg(long)]
        title: Option<String>,
        /// Set or update username field.
        #[arg(long)]
        username: Option<String>,
        /// Set or update URL field.
        #[arg(long)]
        url: Option<String>,
        /// Set or update notes field.
        #[arg(long)]
        notes: Option<String>,
        /// Set or update key=value field (repeatable).
        #[arg(long = "field")]
        fields: Vec<String>,
        /// Replace tags list (repeatable).
        #[arg(long = "tag")]
        tags: Vec<String>,
        /// Prompt securely (or read next stdin line) for updated `password` secret.
        #[arg(long)]
        prompt_secret: bool,
        /// Maximum number of archived history revisions to retain for this item.
        #[arg(long, default_value_t = 20)]
        max_history: usize,
    },

    /// Display archived revision history for an item.
    History {
        vault: PathBuf,
        /// 32-character hex item UUID.
        item_uuid: String,
        #[command(flatten)]
        auth: AuthArgs,
        /// Reveal sensitive secret fields in history entries.
        #[arg(long)]
        show_secrets: bool,
    },

    /// Encrypt a file as 64 KiB chunks in `blobs` and attach it to an existing item.
    Attach {
        vault: PathBuf,
        /// 32-character hex item UUID.
        item_uuid: String,
        /// Local file path to encrypt and attach.
        file: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
        /// Optional MIME type (defaults to application/octet-stream).
        #[arg(long, default_value = "application/octet-stream")]
        mime: String,
    },

    /// Decrypt and verify an item attachment to a local output path.
    ExportBlob {
        vault: PathBuf,
        /// 32-character hex item UUID.
        item_uuid: String,
        /// Attachment filename recorded inside the item.
        filename: String,
        /// Local output path.
        output: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
        /// Overwrite existing output file if present.
        #[arg(long)]
        overwrite: bool,
    },

    /// Import entries and folders from a KDBX3/KDBX4 file into this vault.
    ImportKdbx {
        vault: PathBuf,
        /// Source `.kdbx` file path.
        kdbx: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
        /// Optional KeePass keyfile path for decrypting the `.kdbx` file.
        #[arg(long)]
        kdbx_keyfile: Option<PathBuf>,
        /// Import entries inside KeePass Recycle Bin instead of skipping them.
        #[arg(long)]
        include_recycle_bin: bool,
        /// Skip entries matching an existing active item's (title, username, url) fingerprint.
        #[arg(long)]
        skip_duplicates: bool,
    },

    /// Export this vault to a KDBX4 file and print any unrepresentable features.
    ExportKdbx {
        vault: PathBuf,
        /// Destination `.kdbx` file path.
        output: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
        /// Optional KeePass keyfile path for encrypting the output `.kdbx` file.
        #[arg(long)]
        kdbx_keyfile: Option<PathBuf>,
        /// Overwrite existing output `.kdbx` file if present.
        #[arg(long)]
        overwrite: bool,
    },

    /// Logically delete an item (archives latest revision to history and writes tombstone).
    Delete {
        vault: PathBuf,
        /// 32-character hex item UUID.
        item_uuid: String,
        #[command(flatten)]
        auth: AuthArgs,
    },

    /// Physically remove all tombstoned items and scrub SQLite freelist via VACUUM.
    Purge {
        vault: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
    },

    /// Change master password (Tier 2 requires re-verifying the second factor).
    Passwd {
        vault: PathBuf,
        #[command(flatten)]
        auth: AuthArgs,
        /// Use minimum compliant Argon2id parameters (32 MiB, t=1, p=1).
        #[arg(long)]
        fast_kdf: bool,
    },

    /// Upgrade a Tier 1 vault to Tier 2 with a keyfile (rotates VK without re-encrypting bodies).
    Upgrade {
        vault: PathBuf,
        /// Keyfile path (generated if it does not exist).
        #[arg(long)]
        keyfile: PathBuf,
        /// Label for the new keyfile slot.
        #[arg(long, default_value = "keyfile")]
        keyfile_label: String,
        /// Generate a fresh Bech32m recovery key for the upgraded vault.
        #[arg(long)]
        recovery: bool,
        /// Use minimum compliant Argon2id parameters (32 MiB, t=1, p=1).
        #[arg(long)]
        fast_kdf: bool,
        /// Also prompt for (or read from stdin line 2) a new master password during upgrade.
        #[arg(long)]
        change_password: bool,
        /// Read current password (and new password on line 2 if --change-password) from stdin.
        #[arg(long)]
        password_stdin: bool,
    },
}

pub fn run() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Init {
            vault,
            name,
            tier,
            keyfile,
            keyfile_label,
            recovery,
            fast_kdf,
            password_stdin,
        } => commands::cmd_init(
            &vault,
            &name,
            tier,
            keyfile.as_deref(),
            &keyfile_label,
            recovery,
            fast_kdf,
            password_stdin,
        ),
        Command::KeyfileGen { output } => commands::cmd_keyfile_gen(&output),
        Command::Info { vault, auth } => commands::cmd_info(&vault, &auth),
        Command::Verify { vault, auth } => commands::cmd_verify(&vault, &auth),
        Command::Add {
            vault,
            auth,
            title,
            username,
            url,
            notes,
            fields,
            tags,
            prompt_secret,
        } => commands::cmd_add(
            &vault,
            &auth,
            &title,
            username.as_deref(),
            url.as_deref(),
            notes.as_deref(),
            &fields,
            &tags,
            prompt_secret,
        ),
        Command::List { vault, auth, all } => commands::cmd_list(&vault, &auth, all),
        Command::Get {
            vault,
            item_uuid,
            auth,
            show_secrets,
        } => commands::cmd_get(&vault, &item_uuid, &auth, show_secrets),
        Command::Update {
            vault,
            item_uuid,
            auth,
            title,
            username,
            url,
            notes,
            fields,
            tags,
            prompt_secret,
            max_history,
        } => commands::cmd_update(
            &vault,
            &item_uuid,
            &auth,
            title.as_deref(),
            username.as_deref(),
            url.as_deref(),
            notes.as_deref(),
            &fields,
            &tags,
            prompt_secret,
            max_history,
        ),
        Command::History {
            vault,
            item_uuid,
            auth,
            show_secrets,
        } => commands::cmd_history(&vault, &item_uuid, &auth, show_secrets),
        Command::Attach {
            vault,
            item_uuid,
            file,
            auth,
            mime,
        } => commands::cmd_attach(&vault, &item_uuid, &file, &auth, &mime),
        Command::ExportBlob {
            vault,
            item_uuid,
            filename,
            output,
            auth,
            overwrite,
        } => commands::cmd_export_blob(&vault, &item_uuid, &filename, &output, &auth, overwrite),
        Command::ImportKdbx {
            vault,
            kdbx,
            auth,
            kdbx_keyfile,
            include_recycle_bin,
            skip_duplicates,
        } => commands::cmd_import_kdbx(
            &vault,
            &kdbx,
            &auth,
            kdbx_keyfile.as_deref(),
            include_recycle_bin,
            skip_duplicates,
        ),
        Command::ExportKdbx {
            vault,
            output,
            auth,
            kdbx_keyfile,
            overwrite,
        } => commands::cmd_export_kdbx(&vault, &output, &auth, kdbx_keyfile.as_deref(), overwrite),
        Command::Delete {
            vault,
            item_uuid,
            auth,
        } => commands::cmd_delete(&vault, &item_uuid, &auth),
        Command::Purge { vault, auth } => commands::cmd_purge(&vault, &auth),
        Command::Passwd {
            vault,
            auth,
            fast_kdf,
        } => commands::cmd_passwd(&vault, &auth, fast_kdf),
        Command::Upgrade {
            vault,
            keyfile,
            keyfile_label,
            recovery,
            fast_kdf,
            change_password,
            password_stdin,
        } => commands::cmd_upgrade(
            &vault,
            &keyfile,
            &keyfile_label,
            recovery,
            fast_kdf,
            change_password,
            password_stdin,
        ),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("error: {err}");
            ExitCode::FAILURE
        }
    }
}
