#[tokio::main(flavor = "current_thread")]
async fn main() -> anyhow::Result<()> {
    system_good::mcp::serve().await
}
