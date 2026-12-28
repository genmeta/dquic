pub(crate) mod http09;
pub(crate) mod http3;

use std::{
    collections::{BTreeMap, HashSet},
    io,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use clap::Parser;
use dquic::{
    ArcAddrBook, ArcConnection, CertificateDer, Dock, Endpoint, NameService, ParameterId, PrivateKeyDer, QuicEndpoint, Role, RootCerts,
    Scopes, ServerRegistry, SystemDNS, load_private_key, qtls::PemObject,
};
use http09::Request;
use tokio::{fs, task::JoinSet};

type Error = Box<dyn std::error::Error + Send + Sync>;

#[derive(Parser)]
#[command(about = "HTTP/0.9 and HTTP/3 endpoint for the QUIC Interop Runner")]
struct Options {
    /// Concrete UDP addresses; defaults to the Runner's IPv4 and IPv6 addresses.
    #[arg(long, value_delimiter = ',')]
    bind: Vec<SocketAddr>,
    #[arg(long, default_value = "/certs")]
    certs: PathBuf,
    #[arg(long, default_value = "/www")]
    www: PathBuf,
    #[arg(long, default_value = "/downloads")]
    downloads: PathBuf,
    #[arg(long, value_delimiter = ',', default_value = "server,server4,server6,server46")]
    name: Vec<String>,
    /// Enable QuicEndpoint key logging to SSLKEYLOGFILE.
    #[arg(long)]
    keylog: bool,
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let options = Options::parse();
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "warn".into()))
        .with_writer(std::io::stderr)
        .init();
    let testcase = std::env::var("TESTCASE").unwrap_or_default();
    if !matches!(testcase.as_str(), "handshake" | "transfer" | "multiconnect" | "keyupdate" | "http3") {
        eprintln!("unsupported test case: {testcase}");
        return ExitCode::from(127);
    }
    match run(options, &testcase).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("interop failed: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(options: Options, testcase: &str) -> Result<(), Error> {
    let role = match std::env::var("ROLE")?.as_str() {
        "client" => Role::Client,
        "server" => Role::Server,
        _ => return Err("ROLE must be client or server".into()),
    };
    let ca = fs::read(options.certs.join("ca.pem")).await?;
    RootCerts::set(CertificateDer::pem_slice_iter(&ca).collect::<Result<Vec<_>, _>>()?)?;
    NameService::add(Arc::new(SystemDNS));
    let binds = if options.bind.is_empty() {
        let defaults = match role {
            Role::Client => ["193.167.0.100:0", "[fd00:cafe:cafe:0::100]:0"],
            Role::Server => ["193.167.100.100:443", "[fd00:cafe:cafe:100::100]:443"],
        };
        defaults.into_iter().map(str::parse).collect::<Result<Vec<SocketAddr>, _>>()?
    } else {
        options.bind.clone()
    };
    let mut sockets = Vec::new();
    for bind in binds {
        let socket = Dock::global().ephemeral_socket(bind)?;
        let address = socket.socket().address();
        ArcAddrBook::global().add_sock_addr(address);
        sockets.push((address, socket));
    }
    let result = match role {
        Role::Client => run_client(&options, testcase).await,
        Role::Server => run_server(&options, testcase).await,
    };
    for (address, _) in &sockets {
        ArcAddrBook::global().del_sock_addr(*address);
    }
    result
}

fn configure(endpoint: &mut QuicEndpoint, role: Role, keylog: bool, testcase: &str) -> Result<(), Error> {
    let alpn = if testcase == "http3" {
        h3x::ALPN
    } else {
        http09::ALPN
    };
    endpoint.set_alpn(vec![alpn.to_vec()]);
    endpoint.set_keylog(keylog);
    for (id, value) in [
        (ParameterId::InitialMaxData, 1024 * 1024_u32),
        (ParameterId::InitialMaxStreamsBidi, 32_u32),
        (ParameterId::InitialMaxStreamDataBidiLocal, 64 * 1024),
        (ParameterId::InitialMaxStreamDataBidiRemote, 64 * 1024),
    ] {
        endpoint.set_parameters(role, id, value)?;
    }
    if testcase == "http3" {
        endpoint.set_parameters(role, ParameterId::InitialMaxStreamsUni, 3_u32)?;
        endpoint.set_parameters(role, ParameterId::InitialMaxStreamDataUni, 64 * 1024_u32)?;
    }
    Ok(())
}

async fn run_server(options: &Options, testcase: &str) -> Result<(), Error> {
    let certificates = fs::read(options.certs.join("cert.pem")).await?;
    let certificates = CertificateDer::pem_slice_iter(&certificates).collect::<Result<Vec<_>, _>>()?;
    let key = load_private_key(PrivateKeyDer::from_pem_slice(&fs::read(options.certs.join("priv.key")).await?)?)?;
    let root = Arc::new(fs::canonicalize(&options.www).await?);
    for name in &options.name {
        let identity = Endpoint::new(name, certificates.clone(), key.clone(), Vec::new());
        let mut endpoint: QuicEndpoint = identity.into();
        configure(&mut endpoint, Role::Server, options.keylog, testcase)?;
        let root = root.clone();
        let http3 = testcase == "http3";
        endpoint.listen(Scopes::ALL, move |(_, _, connection)| {
            if http3 {
                tokio::spawn(http3::serve(connection, root.clone()));
            } else {
                tokio::spawn(serve_connection(connection, root.clone()));
            }
        })?;
    }
    let protocol = if testcase == "http3" {
        "HTTP/3"
    } else {
        "HTTP/0.9"
    };
    eprintln!("Serving {protocol} from {}", root.display());
    tokio::signal::ctrl_c().await?;
    for name in &options.name {
        ServerRegistry::global().remove(name);
    }
    Ok(())
}

async fn serve_connection(connection: ArcConnection, root: Arc<PathBuf>) {
    while let Ok((_, (reader, writer))) = connection.accept_bi_stream().await {
        let root = root.clone();
        let connection = connection.clone();
        tokio::spawn(async move {
            if let Err(error) = http09::serve(reader, writer, &root).await {
                eprintln!("HTTP/0.9 stream failed: {error}");
                connection.close(1u32.into(), "HTTP/0.9 request failed");
            }
        });
    }
}

async fn run_client(options: &Options, testcase: &str) -> Result<(), Error> {
    let requests = std::env::var("REQUESTS")?.split_whitespace().map(Request::parse).collect::<Result<Vec<_>, _>>()?;
    if requests.is_empty() {
        return Err("REQUESTS must contain at least one URL".into());
    }
    let mut filenames = HashSet::new();
    for request in &requests {
        if !filenames.insert(&request.filename) {
            return Err(format!("duplicate download filename: {}", request.filename).into());
        }
    }
    fs::create_dir_all(&options.downloads).await?;
    let mut endpoint = QuicEndpoint::anonymous();
    configure(&mut endpoint, Role::Client, options.keylog, testcase)?;
    if testcase == "multiconnect" {
        for request in requests {
            download_files(&endpoint, vec![request], &options.downloads, testcase).await?;
        }
    } else {
        let mut origins = BTreeMap::<String, Vec<Request>>::new();
        for request in requests {
            origins.entry(request.authority.clone()).or_default().push(request);
        }
        for requests in origins.into_values() {
            download_files(&endpoint, requests, &options.downloads, testcase).await?;
        }
    }
    Ok(())
}

async fn download_files(endpoint: &QuicEndpoint, requests: Vec<Request>, directory: &Path, testcase: &str) -> Result<(), Error> {
    let (_, _, connection) = endpoint.connect(requests[0].authority.clone()).await?;
    let http3 = if testcase == "http3" {
        Some(http3::connection(connection.clone(), h3x::Role::Client)?)
    } else {
        None
    };
    let mut tasks = JoinSet::new();
    for (index, request) in requests.into_iter().enumerate() {
        let connection = connection.clone();
        let http3 = http3.clone();
        let key_update = testcase == "keyupdate" && index == 0;
        let path = directory.join(&request.filename);
        let partial = directory.join(format!("{}.part", request.filename));
        tasks.spawn(async move {
            let output = fs::File::create(&partial).await?;
            let bytes = if let Some(http3) = http3 {
                http3::download(&http3, &request, output).await?
            } else {
                let (_, (reader, writer)) =
                    connection.open_bi_stream().await?.ok_or_else(|| io::Error::other("bidirectional stream IDs exhausted"))?;
                http09::download(reader, writer, &request.path, output, key_update.then_some(&connection)).await?
            };
            fs::rename(partial, path).await?;
            eprintln!("Downloaded {} ({bytes} bytes)", request.filename);
            Ok::<_, Error>(())
        });
    }
    let result = async {
        while let Some(result) = tasks.join_next().await {
            result??;
        }
        Ok::<_, Error>(())
    }
    .await;
    let code = match (http3.is_some(), result.is_ok()) {
        (true, true) => h3x::ErrorCode::NoError.as_u64(),
        (true, false) => h3x::ErrorCode::InternalError.as_u64(),
        (false, true) => 0,
        (false, false) => 1,
    };
    let reason = if result.is_ok() {
        "downloads complete"
    } else {
        "download failed"
    };
    connection.close(code.try_into()?, reason).await;
    result
}
