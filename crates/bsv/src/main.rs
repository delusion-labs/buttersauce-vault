use bsv::cli::{dispatch, Cli};
use clap::Parser;

#[tokio::main]
async fn main() {
    let cli = Cli::parse();
    match dispatch(cli).await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("bsv: {error}");
            std::process::exit(1);
        }
    }
}
