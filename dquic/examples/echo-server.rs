//! Run: cargo run -p dquic --example echo-server -- [interface-name]
//! The optional argument is a name such as lo (Linux) or lo0 (macOS).
//! Omit it to let the OS choose the outgoing interface.
use std::sync::Arc;

use dquic::{
    ArcConnection, ArcQuicEndpoint, CertificateDer, Dock, Endpoint, PrivateKeyDer, RootCerts, Scope::Loopback, UdpSocket, load_private_key,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let ifindex = match std::env::args().nth(1) {
        Some(name) => {
            netwatcher::list_interfaces()?
                .into_values()
                .find(|interface| interface.name == name)
                .ok_or_else(|| format!("network interface {name} not found"))?
                .index
        }
        None => 0,
    };
    RootCerts::set([CertificateDer::from(include_bytes!("keychain/ca.der").as_slice())])?;
    let endpoint = Endpoint::new(
        "localhost",
        vec![CertificateDer::from(include_bytes!("keychain/server.der").as_slice())],
        load_private_key(PrivateKeyDer::try_from(include_bytes!("keychain/server.key.der").as_slice())?)?,
        include_bytes!("keychain/server.ocsp").to_vec(),
    );
    Dock::global().with_socket_factory(Arc::new(move |addr| UdpSocket::bind(addr, ifindex)));
    let _socket = Dock::global().use_socket("127.0.0.1:4433".parse()?)?;

    let endpoint: ArcQuicEndpoint = endpoint.into();
    endpoint.listen(Loopback, |(_, _, connection)| {
        tokio::spawn(async move {
            if let Err(error) = echo(connection).await {
                eprintln!("Echo failed: {error}");
            }
        });
    })?;
    println!("Listening on localhost:4433 (Ctrl-C to stop)");
    tokio::signal::ctrl_c().await?;
    endpoint.dismiss();
    Ok(())
}

async fn echo(connection: ArcConnection) -> Result<(), Error> {
    let (_, (mut reader, mut writer)) = connection.accept_bi_stream().await?;
    let mut message = Vec::new();
    reader.read_to_end(&mut message).await?;
    writer.write_all(&message).await?;
    writer.shutdown().await?;
    println!("Echoed {} bytes", message.len());
    drop((reader, writer));
    connection.close(0u32.into(), "echo complete");
    Ok(())
}
