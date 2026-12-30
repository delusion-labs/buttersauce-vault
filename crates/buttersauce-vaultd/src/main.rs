use std::path::PathBuf;

use bsv_core::daemon::{serve_with, ServeConfig};
use bsv_core::paths::daemon_sock_path;
use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "buttersauce-vaultd", about = "Buttersauce Vault daemon")]
struct Args {
    /// Unix control socket path. Defaults to `$BSV_SOCKET` or the runtime dir.
    #[arg(long)]
    socket: Option<PathBuf>,
    /// Extra peer UIDs allowed to connect. Repeatable. Local tests only.
    #[arg(long = "allow-uid")]
    allow_uid: Vec<u32>,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();
    let socket = match args.socket {
        Some(path) => path,
        None => match daemon_sock_path() {
            Ok(path) => path,
            Err(error) => {
                eprintln!("buttersauce-vaultd: {error}");
                std::process::exit(1);
            }
        },
    };
    if let Err(error) = serve_with(ServeConfig {
        socket,
        allow_uids: args.allow_uid,
    })
    .await
    {
        eprintln!("buttersauce-vaultd: {error}");
        std::process::exit(1);
    }
}
