#[tokio::main]
async fn main() -> std::process::ExitCode {
    let code = tally_terminal::run_cli_exit(std::env::args()).await;
    std::process::ExitCode::from(u8::try_from(code).unwrap_or(1))
}
