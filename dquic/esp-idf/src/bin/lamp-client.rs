//! Native dquic + h3x client for the ESP32 lamp endpoints.
use std::{
    fmt,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::{Duration, Instant},
};

use dquic::{
    CertificateDer, Dock, NameService, RootCerts,
    qdns::{EndpointAddr, Family, Publish, PublishFuture, Resolve, ResolveFuture, Source},
};
use futures_util::{FutureExt, StreamExt, stream};
use tokio::time::timeout;

type Error = dquic_esp_idf::Error;

#[derive(Debug)]
struct LampTarget(SocketAddr);

impl fmt::Display for LampTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("explicit lamp target")
    }
}

impl Resolve for LampTarget {
    fn lookup<'a>(&'a self, _: &'a str, _: &'a str, _: Option<Family>) -> ResolveFuture<'a> {
        async move { Ok(stream::iter([(Source::System, EndpointAddr::direct(self.0))]).boxed()) }.boxed()
    }
}

impl Publish for LampTarget {
    fn publish<'a>(&'a self, _: &mut dyn Iterator<Item = EndpointAddr>) -> PublishFuture<'a> {
        async { Ok(()) }.boxed()
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<(), Error> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.len() != 2 || !matches!(args[1].as_str(), "on" | "off") {
        return Err("usage: lamp-client DEVICE_IP:4433 on|off".into());
    }
    let target: SocketAddr = args[0].parse()?;
    let route = UdpSocket::bind(if target.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })?;
    route.connect(target)?;
    let mut local = route.local_addr()?;
    local.set_port(0);
    drop(route);
    RootCerts::set([CertificateDer::from(include_bytes!("../../../examples/keychain/ca.der").as_slice())])?;
    NameService::add(Arc::new(LampTarget(target)));
    let socket = Dock::global().use_socket(local)?;
    eprintln!("dquic + h3x: {} -> {target}, TLS identity localhost", socket.local_addr()?);
    let started = Instant::now();
    let mut phase = "QUIC handshake";
    let result = timeout(Duration::from_secs(20), async {
        let mut endpoint = dquic_esp_idf::http3::client_endpoint()?;
        endpoint.set_keylog(std::env::var_os("SSLKEYLOGFILE").is_some());
        let connection = endpoint.connect(format!("localhost:{}", target.port())).await?;
        eprintln!("QUIC handshake complete in {:?}", started.elapsed());
        phase = "HTTP/3 request and response";
        dquic_esp_idf::http3::control(connection, args[1] == "on").await
    })
    .await
    .map_err(|_| format!("timed out after {:?} during {phase}", started.elapsed()))??;
    // Give the pending QUIC send a scheduling turn before the CLI drops its runtime.
    tokio::task::yield_now().await;
    println!("HTTP/3 {}\n{}", result.0, std::str::from_utf8(&result.1)?);
    if !result.0.is_success() {
        return Err("lamp server rejected the request".into());
    }
    Ok(())
}
