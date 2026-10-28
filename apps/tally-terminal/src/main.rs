#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tally_terminal::run_cli(std::env::args()).await
}
