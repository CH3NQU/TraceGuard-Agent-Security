use traceguard_core::{Result, config::Config};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args == ["--version"] {
        println!("traceguard-core 2026.10.22.10");
        return Ok(());
    }
    if args.len() != 3 || args[1] != "--config" {
        return Err("用法：traceguard-core gateway|collector --config <本机 JSON 配置>".into());
    }
    let config = Config::load(&args[2])?;
    match args[0].as_str() {
        "gateway" => traceguard_core::gateway::serve(config).await,
        "collector" => traceguard_core::collector::serve(config).await,
        _ => Err("未知角色".into()),
    }
}
