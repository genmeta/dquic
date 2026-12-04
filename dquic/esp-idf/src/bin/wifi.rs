use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6},
    sync::{Arc, OnceLock},
    time::Duration,
};

use dquic::{
    CertificateDer, Dock, NameService, RootCerts, Scope, SystemDNS,
    qdns::{Family, Resolve},
    qprotocol::addr_book::Candidate,
};
use esp_idf_sys::network::{dquic_network_snapshot, dquic_network_start, dquic_network_state};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpStream, lookup_host},
    sync::{mpsc, watch},
    time::{MissedTickBehavior, interval, timeout},
};

type Error = dquic_esp_idf::Error;
static CHANGED: OnceLock<watch::Sender<()>> = OnceLock::new();
const STUN_HOST: &str = "nat.genmeta.net";
const PORT: u16 = 4433;
const INTERNET_PROBE_HOST: &str = "www.msftconnecttest.com";
const INTERNET_PROBE_BODY: &[u8] = b"Microsoft Connect Test";
const HTTP_READ_BUFFER_SIZE: usize = 512;
const INTERNET_PROBE_RESPONSE_LIMIT: u64 = 1024;

unsafe extern "C" fn changed() {
    if let Some(notify) = CHANGED.get() {
        notify.send_replace(());
    }
}

fn main() -> Result<(), Error> {
    dquic_esp_idf::initialize_network()?;
    dquic_esp_idf::report_heap("before Wi-Fi");
    unsafe {
        esp_idf_sys::esp!(esp_idf_sys::gpio_set_level(6, 0))?;
        let gpio = esp_idf_sys::gpio_config_t {
            pin_bit_mask: 1 << 6,
            mode: esp_idf_sys::gpio_mode_t_GPIO_MODE_INPUT_OUTPUT,
            ..Default::default()
        };
        esp_idf_sys::esp!(esp_idf_sys::gpio_config(&gpio))?;
    }
    println!("LAMP: GPIO6 initialized off");
    let (notify, events) = watch::channel(());
    CHANGED.set(notify).unwrap();
    unsafe {
        esp_idf_sys::esp!(dquic_network_start(Some(changed)))?;
    }
    dquic_esp_idf::report_heap("Wi-Fi started");
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .max_blocking_threads(1)
        .thread_stack_size(dquic_esp_idf::BLOCKING_TASK_STACK_SIZE)
        .build()?
        .block_on(run(events))
}

fn snapshot() -> Result<dquic_network_state, Error> {
    // The C snapshot contains only booleans, integers and byte arrays.
    let mut state: dquic_network_state = unsafe { std::mem::zeroed() };
    unsafe {
        esp_idf_sys::esp!(dquic_network_snapshot(&mut state))?;
    }
    Ok(state)
}

fn addresses(state: &dquic_network_state) -> Vec<SocketAddr> {
    if !state.connected {
        return Vec::new();
    }
    let mut addresses = Vec::new();
    let ipv4 = Ipv4Addr::from(state.ipv4);
    if !ipv4.is_unspecified() {
        addresses.push(SocketAddr::new(ipv4.into(), PORT));
    }
    for bytes in &state.ipv6[..state.ipv6_count as usize] {
        let ip = Ipv6Addr::from(*bytes);
        if !ip.is_unspecified() && !ip.is_multicast() {
            let scope = if ip.is_unicast_link_local() {
                state.ifindex
            } else {
                0
            };
            addresses.push(SocketAddrV6::new(ip, PORT, 0, scope).into());
        }
    }
    addresses.sort();
    addresses.dedup();
    addresses
}

async fn bootstrap() -> (Vec<std::net::SocketAddrV4>, Vec<SocketAddrV6>) {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for family in [Family::V4, Family::V6] {
        let lookup = async {
            use futures_util::StreamExt;
            let records = SystemDNS.lookup(STUN_HOST, "20002", Some(family)).await?;
            Ok::<_, std::io::Error>(records.collect::<Vec<_>>().await)
        };
        match timeout(Duration::from_secs(10), lookup).await {
            Ok(Ok(records)) => {
                for (_, endpoint) in records {
                    match endpoint.addr() {
                        SocketAddr::V4(address) => ipv4.push(address),
                        SocketAddr::V6(address) => ipv6.push(address),
                    }
                }
            }
            result => eprintln!("STUN DNS {family:?}: {result:?}"),
        }
    }
    (ipv4, ipv6)
}

async fn probe_response(mut stream: TcpStream) -> io::Result<()> {
    stream.write_all(b"GET /connecttest.txt HTTP/1.1\r\nHost: www.msftconnecttest.com\r\nConnection: close\r\n\r\n").await?;
    // Bound headers and payload together; redirects and portal pages are not success.
    let mut stream = BufReader::with_capacity(HTTP_READ_BUFFER_SIZE, stream).take(INTERNET_PROBE_RESPONSE_LIMIT);
    let mut line = String::new();
    stream.read_line(&mut line).await?;
    if !line.starts_with("HTTP/1.1 200 ") && !line.starts_with("HTTP/1.0 200 ") {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Internet probe did not return HTTP 200"));
    }
    let mut length = None;
    loop {
        line.clear();
        if stream.read_line(&mut line).await? == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "Incomplete Internet probe headers"));
        }
        if line == "\r\n" {
            break;
        }
        let header = line.to_ascii_lowercase();
        if let Some(value) = header.strip_prefix("content-length:") {
            length = Some(value.trim().parse::<usize>().map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error))?);
        }
        if header.starts_with("transfer-encoding:") {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "Unexpected Internet probe encoding"));
        }
    }
    if length != Some(INTERNET_PROBE_BODY.len()) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Unexpected Internet probe length"));
    }
    let mut body = [0; INTERNET_PROBE_BODY.len()];
    stream.read_exact(&mut body).await?;
    if body != INTERNET_PROBE_BODY {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "Internet probe content mismatch"));
    }
    Ok(())
}

async fn probe_internet() -> Result<(), Error> {
    // Let the system DNS lookup finish under its own timeouts before retrying.
    // Dropping timed-out blocking DNS jobs would leave them queued on this small target.
    let addresses = lookup_host((INTERNET_PROBE_HOST, 80)).await?.collect::<Vec<_>>();
    timeout(Duration::from_secs(8), async { probe_response(TcpStream::connect(addresses.as_slice()).await?).await }).await??;
    Ok(())
}

fn initialize_dquic() -> Result<(), Error> {
    RootCerts::set([CertificateDer::from(include_bytes!("../../../examples/keychain/ca.der").as_slice())])?;
    NameService::add(Arc::new(SystemDNS));
    println!("NETWORK: RootCerts and SystemDNS registered");
    let book = dquic::ArcAddrBook::global().clone();
    let (notify, mut candidates) = mpsc::unbounded_channel();
    book.attach_puncher(notify);
    tokio::spawn(book.change_then_publish_with_scope(NameService::get(), Scope::Internal | Scope::External));
    tokio::spawn(async move {
        while let Some(candidate) = candidates.recv().await {
            match candidate {
                Candidate::New { link, nat } => println!("STUN: local={} public={} nat={nat:?}", link.src, link.dst),
                Candidate::Invalid { link } => println!("STUN: withdrawn {link:?}"),
            }
        }
    });
    Ok(())
}

async fn run(mut events: watch::Receiver<()>) -> Result<(), Error> {
    let mut timer = interval(Duration::from_secs(5));
    timer.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut servers = None;
    let mut previous = Vec::new();
    let mut sockets: Vec<Arc<dquic::UdpSocket>> = Vec::new();
    let mut online = false;
    let mut initialized = false;
    let mut listening = false;
    println!("READY: Wi-Fi firmware running");
    println!("NETWORK: waiting for Internet before dquic initialization");
    loop {
        tokio::select! { result = events.changed() => { result?; }, _ = timer.tick() => {} }
        let state = snapshot()?;
        let current = addresses(&state);
        sockets.retain(|socket| Dock::global().find_socket(socket.address()).is_some());
        if current != previous {
            servers = None;
            online = false;
            println!("NETWORK: addresses {current:?}");
            previous = current.clone();
        }
        if current.is_empty() {
            servers = None;
            continue;
        }
        if !state.provisioned {
            continue;
        }
        if !online {
            if let Err(error) = probe_internet().await {
                eprintln!("NETWORK: Internet probe failed; dquic waits: {error}");
                continue;
            }
            let state = snapshot()?;
            if !state.provisioned || addresses(&state) != current {
                continue;
            }
            online = true;
            println!("NETWORK: Internet reachable (HTTP probe verified)");
        }
        if !initialized {
            initialize_dquic()?;
            initialized = true;
            dquic_esp_idf::report_heap("dquic initialized");
        }
        let dock = Dock::global();
        if servers.is_none() {
            let resolved = bootstrap().await;
            if addresses(&snapshot()?) != current {
                continue;
            }
            dock.bootstrap4(resolved.0.iter().copied());
            dock.bootstrap6(resolved.1.iter().copied());
            println!("STUN: bootstrap4={:?} bootstrap6={:?}", resolved.0, resolved.1);
            if resolved.0.is_empty() && resolved.1.is_empty() {
                continue;
            }
            servers = Some(resolved);
        }
        for address in current {
            if dock.find_socket(address).is_some() {
                continue;
            }
            match dock.use_socket(address) {
                Ok(socket) => {
                    println!("NETWORK: registered {}", socket.address());
                    sockets.push(socket);
                    dquic_esp_idf::report_heap("socket added");
                }
                Err(error) => eprintln!("NETWORK: bind {address}: {error}"),
            }
        }
        if state.time_synced && !listening {
            dquic_esp_idf::http3::listen(set_lamp)?;
            listening = true;
            dquic_esp_idf::report_heap("HTTP/3 ready");
            println!("READY: HTTP/3 lamp server on port {PORT} (POST /lamp/on, POST /lamp/off)");
        }
    }
}

fn set_lamp(on: bool) -> Result<bool, Error> {
    unsafe {
        esp_idf_sys::esp!(esp_idf_sys::gpio_set_level(6, u32::from(on)))?;
        Ok(esp_idf_sys::gpio_get_level(6) != 0)
    }
}
