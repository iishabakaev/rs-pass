use std::net::IpAddr;

use tokio_postgres::Config;
use tokio_postgres::config::{Host, SslMode, SslNegotiation};
use tokio_postgres_rustls::MakeRustlsConnect;

pub(super) fn connection(url: &str) -> anyhow::Result<(Config, MakeRustlsConnect)> {
    // Parser errors can include the password. Validate every failover target, including hostaddr
    // overrides, before the driver can send a startup packet on a plaintext connection.
    let mut config: Config = url
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid Postgres URL"))?;
    if config.get_ssl_mode() == SslMode::Disable {
        anyhow::ensure!(
            config.get_hosts().iter().all(local)
                && config.get_hostaddrs().iter().all(IpAddr::is_loopback),
            "plaintext Postgres requires a local socket or loopback IP"
        );
    } else {
        // The driver's default (prefer) accepts an unauthenticated TLS refusal.
        config.ssl_mode(SslMode::Require);
    }
    let mut tls = rs_pass_tls::client()?;
    if config.get_ssl_negotiation() == SslNegotiation::Direct {
        tls.alpn_protocols = vec![b"postgresql".to_vec()];
    }
    Ok((config, MakeRustlsConnect::new(tls)))
}

fn local(host: &Host) -> bool {
    match host {
        Host::Tcp(host) => host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback()),
        #[cfg(unix)]
        Host::Unix(_) => true,
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read as _, Write as _};
    use std::net::{TcpListener, TcpStream};
    use std::time::Duration;

    use super::*;

    fn ssl_request(stream: &mut TcpStream) -> std::io::Result<()> {
        let mut request = [0; 8];
        stream.read_exact(&mut request)?;
        assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47]);
        Ok(())
    }

    #[test]
    fn plaintext_is_local_even_on_failover_or_hostaddr_override() -> anyhow::Result<()> {
        for url in [
            "postgres://127.0.0.1,db.invalid/db?sslmode=disable",
            "postgres://127.0.0.1/db?sslmode=disable&hostaddr=192.0.2.1",
            "postgres://db.invalid/db?sslmode=disable",
        ] {
            assert!(connection(url).is_err());
        }
        for url in [
            "postgres://127.0.0.1/db?sslmode=disable",
            "postgres://[::1]/db?sslmode=disable",
            #[cfg(unix)]
            "postgres://user:password@%2Fvar%2Frun%2Fpostgresql/db?sslmode=disable",
        ] {
            assert_eq!(connection(url)?.0.get_ssl_mode(), SslMode::Disable);
        }
        Ok(())
    }

    #[tokio::test]
    async fn tls_refusal_never_sends_postgres_startup() -> anyhow::Result<()> {
        for mode in ["", "?sslmode=prefer", "?sslmode=require"] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let url = format!("postgres://test@{}/db{mode}", listener.local_addr()?);
            let (config, tls) = connection(&url)?;
            let peer = std::thread::spawn(move || -> std::io::Result<()> {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                ssl_request(&mut stream)?;
                stream.write_all(b"N")?;
                assert_eq!(stream.read(&mut [0])?, 0);
                Ok(())
            });
            assert!(config.connect(tls).await.is_err());
            peer.join().expect("local Postgres peer")?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn postgres_offers_only_hybrid_tls_and_sets_alpn_for_direct_dials() -> anyhow::Result<()>
    {
        use rustls::{NamedGroup, server::Acceptor};

        for direct in [false, true] {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let mode = if direct { "?sslnegotiation=direct" } else { "" };
            let url = format!("postgres://test@{}/db{mode}", listener.local_addr()?);
            let (config, tls) = connection(&url)?;
            let peer = std::thread::spawn(move || -> std::io::Result<()> {
                let (mut stream, _) = listener.accept()?;
                stream.set_read_timeout(Some(Duration::from_secs(3)))?;
                if !direct {
                    ssl_request(&mut stream)?;
                    stream.write_all(b"S")?;
                }
                let mut acceptor = Acceptor::default();
                while acceptor.read_tls(&mut stream)? != 0 {
                    if let Some(accepted) = acceptor.accept().expect("valid ClientHello") {
                        let hello = accepted.client_hello();
                        assert_eq!(
                            hello.named_groups(),
                            Some([NamedGroup::X25519MLKEM768].as_slice())
                        );
                        let protocols = hello.alpn().map(Iterator::collect::<Vec<_>>);
                        assert_eq!(protocols, direct.then(|| vec![b"postgresql".as_slice()]));
                        return Ok(());
                    }
                }
                Err(std::io::ErrorKind::UnexpectedEof.into())
            });
            assert!(config.connect(tls).await.is_err());
            peer.join().expect("local Postgres peer")?;
        }
        Ok(())
    }
}
