mod adapter;
mod ami;
mod number;

#[tokio::main]
async fn main() {
    if let Err(error) = adapter::run().await {
        eprintln!("vcall-asterisk-adapter: {error:#}");
        std::process::exit(1);
    }
}
