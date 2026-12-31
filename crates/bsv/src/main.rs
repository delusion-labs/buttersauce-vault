use bsv::cli::{dispatch, Cli};
use clap::Parser;

#[tokio::main]
async fn main() {
    bsv_sandbox::harden_current_process();
    let cli = Cli::parse();
    match dispatch(cli).await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("bsv: {error}");
            std::process::exit(1);
        }
    }
}
