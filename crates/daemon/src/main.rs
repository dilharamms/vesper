#![deny(unsafe_code)]

//! Vesper control-plane daemon entrypoint (M2/M4 HTTP/gRPC server & supervisor scaffold).

use anyhow::Result;
use tracing::info;
use vesper_storage::RedactingMakeWriter;

fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_writer(RedactingMakeWriter::new(std::io::stderr))
        .init();

    info!(
        version = env!("CARGO_PKG_VERSION"),
        "vesper-daemon scaffold initialized (HTTP/gRPC supervisor ships in M2)"
    );
    Ok(())
}
