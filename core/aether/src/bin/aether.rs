#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--sni-probe")) {
        aether::run_sni_probe().await?;
    } else {
        aether::run_cli().await?;
    }
    Ok(())
}
