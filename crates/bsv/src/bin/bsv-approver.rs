use std::io::Read;
use std::path::PathBuf;

use bsv::approval::{approver_passphrase, review_and_sign};
use bsv::{BsvError, Result};
use bsv_core::signer::{self, ApproverKey};
use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "bsv-approver",
    version,
    about = "Offline signer for Buttersauce Vault approvals. Keep its key on a separate device."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct KeyArg {
    /// Approver key file (default ~/.config/bsv-approver/approver.key)
    #[arg(long, env = "BSV_APPROVER_KEY")]
    key: Option<PathBuf>,
}

impl KeyArg {
    fn path(self) -> Result<PathBuf> {
        match self.key {
            Some(path) => Ok(path),
            None => Ok(signer::default_key_path()?),
        }
    }
}

#[derive(Args)]
struct ChallengeArg {
    /// Challenge text shown by `bsv` (bsvc1.…); read from stdin when omitted
    challenge: Option<String>,
    /// Read the challenge from a file
    #[arg(long, conflicts_with = "challenge")]
    file: Option<PathBuf>,
}

impl ChallengeArg {
    fn read(self) -> Result<bsv_core::approver::PendingChallenge> {
        let text = match (self.challenge, self.file) {
            (Some(text), _) => text,
            (None, Some(path)) => std::fs::read_to_string(path)?,
            (None, None) => {
                eprintln!("Paste the challenge, then press Ctrl-D:");
                let mut text = String::new();
                std::io::stdin()
                    .take(128 * 1024)
                    .read_to_string(&mut text)?;
                text
            }
        };
        Ok(signer::decode_challenge(&text)?)
    }
}

#[derive(Subcommand)]
enum Command {
    /// Create an encrypted approver key and print its public key
    Keygen(KeyArg),
    /// Print the public key and key id
    Pubkey(KeyArg),
    /// Show what a challenge asks for without signing
    Inspect(ChallengeArg),
    /// Review a challenge and print a signature for it
    Sign {
        #[command(flatten)]
        challenge: ChallengeArg,
        #[command(flatten)]
        key: KeyArg,
        /// Sign without asking for confirmation
        #[arg(long)]
        yes: bool,
    },
}

fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Keygen(key) => {
            let path = key.path()?;
            if path.exists() {
                return Err(BsvError::msg(format!(
                    "{} already exists; refusing to overwrite it",
                    path.display()
                )));
            }
            let key = ApproverKey::generate(&path, &approver_passphrase(true)?)?;
            eprintln!("wrote {}", path.display());
            eprintln!(
                "pair it with: bsv approver pair --label NAME --pubkey {}",
                key.pubkey_hex()
            );
            println!("key_id={}", key.key_id());
            println!("pubkey={}", key.pubkey_hex());
        }
        Command::Pubkey(key) => {
            let (id, pubkey) = signer::public_info(&key.path()?)?;
            println!("key_id={id}");
            println!("pubkey={pubkey}");
        }
        Command::Inspect(challenge) => print!("{}", signer::describe(&challenge.read()?)),
        Command::Sign {
            challenge,
            key,
            yes,
        } => {
            let sub = review_and_sign(&key.path()?, &challenge.read()?, yes)?;
            println!("{}", signer::encode_signature(&sub));
        }
    }
    Ok(())
}

fn main() {
    bsv_sandbox::harden_current_process();
    if let Err(error) = run(Cli::parse()) {
        eprintln!("bsv-approver: {error}");
        std::process::exit(1);
    }
}
