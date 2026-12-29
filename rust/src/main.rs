//! Minimal TLS 1.3 client pinned to one key-exchange group via rustls + aws-lc-rs.
//!
//! Used by `scripts/compare_rustls.py` to compare `rustls` (aws-lc-rs) against OpenSSL 3.5
//! against the exact same server certificate and single-group configuration.

use std::env;
use std::fs;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::{default_provider, kx_group};
use rustls::crypto::SupportedKxGroup;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore};

struct CountingStream {
    inner: TcpStream,
    read_bytes: usize,
    write_bytes: usize,
}

impl CountingStream {
    fn new(inner: TcpStream) -> Self {
        Self {
            inner,
            read_bytes: 0,
            write_bytes: 0,
        }
    }
}

impl Read for CountingStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.inner.read(buf)?;
        self.read_bytes += n;
        Ok(n)
    }
}

impl Write for CountingStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let n = self.inner.write(buf)?;
        self.write_bytes += n;
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

fn select_kx_group(name: &str) -> Result<&'static dyn SupportedKxGroup, String> {
    match name {
        "X25519" => Ok(kx_group::X25519),
        "secp256r1" => Ok(kx_group::SECP256R1),
        "X25519MLKEM768" => Ok(kx_group::X25519MLKEM768),
        "SecP256r1MLKEM768" => Ok(kx_group::SECP256R1MLKEM768),
        "SecP384r1MLKEM1024" => Ok(kx_group::SECP384R1MLKEM1024),
        other => Err(format!(
            "unsupported group '{other}'; choose from X25519, secp256r1, X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024"
        )),
    }
}

fn build_config(group_name: &str, ca_file: Option<&str>) -> Result<Arc<ClientConfig>, String> {
    let kx = select_kx_group(group_name)?;
    let mut provider = default_provider();
    provider.kx_groups = vec![kx];

    let mut roots = RootCertStore::empty();
    if let Some(path) = ca_file {
        let data = fs::read(path).map_err(|e| format!("failed to read CA file {path}: {e}"))?;
        let mut loaded = 0usize;
        for cert in CertificateDer::pem_slice_iter(&data) {
            let cert = cert.map_err(|e| format!("failed to parse PEM cert: {e}"))?;
            roots
                .add(cert)
                .map_err(|e| format!("failed to add root cert: {e}"))?;
            loaded += 1;
        }
        if loaded == 0 {
            return Err(format!("no certificates found in {path}"));
        }
    }

    let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| format!("TLS 1.3 config error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.resumption = Resumption::disabled();
    Ok(Arc::new(config))
}

fn measure_client_hello(config: Arc<ClientConfig>) -> Result<(usize, usize), String> {
    let server_name =
        ServerName::try_from("localhost").map_err(|e| format!("invalid server name: {e}"))?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| format!("ClientConnection::new failed: {e}"))?;
    let mut buf = Vec::with_capacity(4096);
    while conn.wants_write() {
        conn.write_tls(&mut buf)
            .map_err(|e| format!("write_tls failed: {e}"))?;
    }
    if buf.len() < 6 || buf[0] != 0x16 || buf[5] != 0x01 {
        return Err(format!(
            "unexpected initial TLS record (len={}, content_type={:?}, hs_type={:?})",
            buf.len(),
            buf.first(),
            buf.get(5)
        ));
    }
    // TLS record header is 5 bytes; handshake message includes 4-byte handshake header.
    let record_len = buf.len();
    let msg_len = record_len - 5;
    Ok((record_len, msg_len))
}

fn one_handshake(config: Arc<ClientConfig>, addr: &str) -> Result<(usize, usize, String), String> {
    let tcp = TcpStream::connect(addr).map_err(|e| format!("connect {addr} failed: {e}"))?;
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let mut stream = CountingStream::new(tcp);
    let server_name =
        ServerName::try_from("localhost").map_err(|e| format!("invalid server name: {e}"))?;
    let mut conn = ClientConnection::new(config, server_name)
        .map_err(|e| format!("ClientConnection::new failed: {e}"))?;
    while conn.is_handshaking() {
        conn.complete_io(&mut stream)
            .map_err(|e| format!("handshake I/O failed: {e}"))?;
    }
    let negotiated = conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "unknown".to_string());
    Ok((stream.write_bytes, stream.read_bytes, negotiated))
}

fn norm_group(debug_name: &str) -> String {
    match debug_name.to_ascii_uppercase().as_str() {
        "SECP256R1" => "secp256r1".to_string(),
        "SECP256R1MLKEM768" => "SecP256r1MLKEM768".to_string(),
        "SECP384R1MLKEM1024" => "SecP384r1MLKEM1024".to_string(),
        _ => debug_name.to_string(),
    }
}

fn median(vals: &[f64]) -> f64 {
    if vals.is_empty() {
        return 0.0;
    }
    let mut s = vals.to_vec();
    s.sort_by(|a, b| a.total_cmp(b));
    let mid = s.len() / 2;
    if s.len() % 2 == 1 {
        s[mid]
    } else {
        (s[mid - 1] + s[mid]) / 2.0
    }
}

fn run_throughput(
    config: Arc<ClientConfig>,
    addr: &str,
    seconds: u64,
) -> Result<(u64, f64), String> {
    let start = Instant::now();
    let deadline = start + Duration::from_secs(seconds);
    let mut count = 0u64;
    while Instant::now() < deadline {
        one_handshake(Arc::clone(&config), addr)?;
        count += 1;
    }
    let wall = start.elapsed().as_secs_f64();
    if count == 0 {
        return Err("completed 0 handshakes".to_string());
    }
    Ok((count, wall))
}

struct Args {
    connect: String,
    ca_file: String,
    group: String,
    seconds: u64,
    runs: usize,
    warmup: usize,
    bytes_only: bool,
}

fn parse_args() -> Result<Args, String> {
    let mut it = env::args().skip(1);
    let mut connect = None;
    let mut ca_file = None;
    let mut group = None;
    let mut seconds = 2u64;
    let mut runs = 3usize;
    let mut warmup = 1usize;
    let mut bytes_only = false;

    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--connect" => connect = Some(it.next().ok_or("missing --connect value")?),
            "--ca-file" => ca_file = Some(it.next().ok_or("missing --ca-file value")?),
            "--group" => group = Some(it.next().ok_or("missing --group value")?),
            "--seconds" => {
                seconds = it
                    .next()
                    .ok_or("missing --seconds value")?
                    .parse()
                    .map_err(|_| "invalid --seconds")?;
            }
            "--runs" => {
                runs = it
                    .next()
                    .ok_or("missing --runs value")?
                    .parse()
                    .map_err(|_| "invalid --runs")?;
            }
            "--warmup" => {
                warmup = it
                    .next()
                    .ok_or("missing --warmup value")?
                    .parse()
                    .map_err(|_| "invalid --warmup")?;
            }
            "--bytes-only" => bytes_only = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(Args {
        connect: connect.ok_or("--connect is required")?,
        ca_file: ca_file.ok_or("--ca-file is required")?,
        group: group.ok_or("--group is required")?,
        seconds,
        runs,
        warmup,
        bytes_only,
    })
}

fn main() {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let config = match build_config(&args.group, Some(&args.ca_file)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let (ch_rec, ch_msg) = match measure_client_hello(Arc::clone(&config)) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let (bytes_written, bytes_read, neg_raw) =
        match one_handshake(Arc::clone(&config), &args.connect) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: {e}");
                std::process::exit(1);
            }
        };
    let negotiated = norm_group(&neg_raw);
    if negotiated != args.group {
        eprintln!("error: negotiated {negotiated}, expected {}", args.group);
        std::process::exit(1);
    }

    let mut runs_out: Vec<(u64, f64)> = Vec::new();
    if !args.bytes_only {
        for _ in 0..args.warmup {
            if let Err(e) = run_throughput(Arc::clone(&config), &args.connect, args.seconds) {
                eprintln!("error: warmup failed: {e}");
                std::process::exit(1);
            }
        }
        for _ in 0..args.runs {
            match run_throughput(Arc::clone(&config), &args.connect, args.seconds) {
                Ok(v) => runs_out.push(v),
                Err(e) => {
                    eprintln!("error: run failed: {e}");
                    std::process::exit(1);
                }
            }
        }
    }

    let rates: Vec<f64> = runs_out.iter().map(|(c, w)| (*c as f64) / *w).collect();
    let med = median(&rates);
    let min_r = rates.iter().copied().fold(f64::INFINITY, f64::min);
    let max_r = rates.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    let (min_out, max_out) = if rates.is_empty() {
        (0.0, 0.0)
    } else {
        (min_r, max_r)
    };
    let runs_json = runs_out
        .iter()
        .map(|(c, w)| format!("{{\"connections\":{c},\"wall_seconds\":{w:.4}}}"))
        .collect::<Vec<_>>()
        .join(",");

    println!(
        "{{\"client\":\"rustls\",\"group\":\"{}\",\"negotiated_group\":\"{negotiated}\",\
\"client_hello_record_bytes\":{ch_rec},\"client_hello_msg_bytes\":{ch_msg},\
\"bytes_written\":{bytes_written},\"bytes_read\":{bytes_read},\
\"runs\":[{runs_json}],\"median_per_second\":{med:.2},\
\"min_per_second\":{min_out:.2},\"max_per_second\":{max_out:.2}}}",
        args.group
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unknown_group() {
        assert!(select_kx_group("NOT_A_GROUP").is_err());
    }

    #[test]
    fn hybrid_client_hello_grows_by_mlkem768_ek() {
        let c_x25519 = build_config("X25519", None).expect("x25519 config");
        let c_hybrid = build_config("X25519MLKEM768", None).expect("hybrid config");
        let (_, msg_classic) = measure_client_hello(c_x25519).expect("classic CH");
        let (_, msg_hybrid) = measure_client_hello(c_hybrid).expect("hybrid CH");
        // FIPS 203 Table 3: ML-KEM-768 encapsulation key is exactly 1,184 bytes.
        assert_eq!(msg_hybrid - msg_classic, 1184);
    }

    #[test]
    fn secp384r1_mlkem1024_supported() {
        let c = build_config("SecP384r1MLKEM1024", None).expect("p384 mlkem1024 config");
        let (_, msg_len) = measure_client_hello(c).expect("p384 mlkem1024 CH");
        assert!(msg_len > 1568);
    }
}
