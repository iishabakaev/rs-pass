//! An isolated relay. The proxy strips one arbitrary deployment prefix per connection.
use std::net::SocketAddr;
use std::path::Path;
use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::{TcpListener, TcpStream};

pub(super) struct Relay {
    pub url: String,
    stop: tokio::sync::oneshot::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Relay {
    pub fn start(database: &Path) -> Self {
        let config = rs_pass_server::Config {
            database_url: database.display().to_string(),
            ..rs_pass_server::Config::default()
        };
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let bind = || runtime.block_on(TcpListener::bind("127.0.0.1:0")).unwrap();
        let backend = bind();
        let upstream = backend.local_addr().unwrap();
        let listener = bind();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let thread = std::thread::spawn(move || {
            runtime.block_on(async move {
                tokio::select! {
                    result = rs_pass_server::serve(backend, config) => result.unwrap(),
                    () = forward(listener, upstream) => {},
                    _ = stopped => {},
                }
            });
        });
        Self { url, stop, thread }
    }

    pub fn stop(self) {
        self.stop.send(()).unwrap();
        self.thread.join().unwrap();
    }
}

async fn forward(listener: TcpListener, upstream: SocketAddr) {
    loop {
        let (stream, _) = listener.accept().await.unwrap();
        tokio::spawn(async move {
            proxy(stream, upstream).await.unwrap();
        });
    }
}

async fn proxy(stream: TcpStream, upstream: SocketAddr) -> std::io::Result<()> {
    let mut client = BufReader::new(stream);
    let mut line = String::new();
    client.read_line(&mut line).await?;
    let (method, path) = line.split_once(' ').unwrap();
    let (_, endpoint) = path.split_once("/v1/").unwrap();
    let mut server = TcpStream::connect(upstream).await?;
    server
        .write_all(format!("{method} /v1/{endpoint}Connection: close\r\n").as_bytes())
        .await?;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}
