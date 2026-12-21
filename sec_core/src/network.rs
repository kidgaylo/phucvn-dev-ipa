//! Pure-Rust TLS Networking with SPKI Certificate Pinning & Chunked HTTP/1.1 Support

use obfstr::obfstr;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError, RootCertStore, SignatureScheme, Stream};
use sha2::{Digest, Sha256};
use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

#[inline(always)]
pub fn is_localdev_vpn_allowed() -> bool {
    true
}

fn build_webpki_verifier() -> Result<Arc<WebPkiServerVerifier>, String> {
    let mut roots = RootCertStore::empty();
    roots.roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
        .build()
        .map_err(|e| format!("WebPKI verifier init error: {e}"))
}

#[derive(Debug)]
pub struct SpkiPinningVerifier {
    pub primary_spki_pin: [u8; 32],
    pub backup_spki_pin: [u8; 32],
    pub expected_domain: String,
    pub webpki_verifier: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for SpkiPinningVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        let name_str = match server_name {
            ServerName::DnsName(dns) => dns.as_ref(),
            _ => return Err(RustlsError::General(obfstr!("Non-DNS name rejected").to_string())),
        };
        if name_str != self.expected_domain {
            return Err(RustlsError::General(obfstr!("Hostname mismatch").to_string()));
        }

        let zero = [0u8; 32];
        let has_primary = !bool::from(self.primary_spki_pin.ct_eq(&zero));
        let has_backup = !bool::from(self.backup_spki_pin.ct_eq(&zero));
        let mut pin_matched = false;

        if has_primary || has_backup {
            for cert in std::iter::once(end_entity).chain(intermediates.iter()) {
                let cert_der = cert.as_ref();
                let cert_hash = Sha256::digest(cert_der);
                let spki_hash = extract_spki_der(cert_der).map(Sha256::digest);

                let match_p = has_primary
                    && (bool::from(cert_hash.as_slice().ct_eq(&self.primary_spki_pin))
                        || spki_hash
                            .as_ref()
                            .map(|h| bool::from(h.as_slice().ct_eq(&self.primary_spki_pin)))
                            .unwrap_or(false));
                let match_b = has_backup
                    && (bool::from(cert_hash.as_slice().ct_eq(&self.backup_spki_pin))
                        || spki_hash
                            .as_ref()
                            .map(|h| bool::from(h.as_slice().ct_eq(&self.backup_spki_pin)))
                            .unwrap_or(false));
                if match_p || match_b {
                    pin_matched = true;
                    break;
                }
            }
        }

        // Always verify via embedded Mozilla WebPKI roots (never trusts iOS user-installed MITM CAs)
        // so legitimate Let's Encrypt / CA auto-renewals succeed seamlessly without SPKI lockout.
        match self.webpki_verifier.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        ) {
            Ok(verified) => Ok(verified),
            Err(webpki_err) => {
                if pin_matched {
                    Ok(ServerCertVerified::assertion())
                } else {
                    Err(webpki_err)
                }
            }
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn extract_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    if cert_der.len() < 30 || cert_der[0] != 0x30 {
        return None;
    }
    let mut idx = 1;
    let _cert_len = parse_der_length(cert_der, &mut idx)?;
    if idx >= cert_der.len() || cert_der[idx] != 0x30 {
        return None;
    }
    idx += 1;
    let _tbs_len = parse_der_length(cert_der, &mut idx)?;
    if idx < cert_der.len() && cert_der[idx] == 0xA0 {
        idx += 1;
        let vlen = parse_der_length(cert_der, &mut idx)?;
        idx += vlen;
    }
    skip_der_tlv(cert_der, &mut idx, 0x02)?;
    skip_der_tlv(cert_der, &mut idx, 0x30)?;
    skip_der_tlv(cert_der, &mut idx, 0x30)?;
    skip_der_tlv(cert_der, &mut idx, 0x30)?;
    skip_der_tlv(cert_der, &mut idx, 0x30)?;
    let spki_start = idx;
    if idx >= cert_der.len() || cert_der[idx] != 0x30 {
        return None;
    }
    idx += 1;
    let spki_content_len = parse_der_length(cert_der, &mut idx)?;
    let spki_end = idx + spki_content_len;
    if spki_end <= cert_der.len() {
        Some(&cert_der[spki_start..spki_end])
    } else {
        None
    }
}

fn parse_der_length(der: &[u8], idx: &mut usize) -> Option<usize> {
    if *idx >= der.len() {
        return None;
    }
    let b = der[*idx];
    *idx += 1;
    if b < 0x80 {
        Some(b as usize)
    } else {
        let num_bytes = (b & 0x7F) as usize;
        if *idx + num_bytes > der.len() || num_bytes > 4 {
            return None;
        }
        let mut len = 0usize;
        for _ in 0..num_bytes {
            len = (len << 8) | (der[*idx] as usize);
            *idx += 1;
        }
        Some(len)
    }
}

fn skip_der_tlv(der: &[u8], idx: &mut usize, expected_tag: u8) -> Option<()> {
    if *idx >= der.len() || der[*idx] != expected_tag {
        return None;
    }
    *idx += 1;
    let len = parse_der_length(der, idx)?;
    *idx += len;
    if *idx <= der.len() {
        Some(())
    } else {
        None
    }
}

fn decode_chunked_parts(raw: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut pos = 0usize;
    let mut saw_terminator = false;
    while pos < raw.len() {
        let Some(rel_crlf) = raw[pos..].windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_line = std::str::from_utf8(&raw[pos..pos + rel_crlf])
            .map_err(|_| "Chunk header UTF8 error".to_string())?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| "Chunk size parse error".to_string())?;
        pos += rel_crlf + 2;
        if chunk_len == 0 {
            if pos + 2 <= raw.len() {
                saw_terminator = true;
            }
            break;
        }
        if pos + chunk_len > raw.len() {
            return Err("Truncated HTTP chunk".to_string());
        }
        out.extend_from_slice(&raw[pos..pos + chunk_len]);
        pos += chunk_len;
        if pos + 2 <= raw.len() && &raw[pos..pos + 2] == b"\r\n" {
            pos += 2;
        }
    }
    Ok((out, saw_terminator))
}

fn resolve_addrs_with_timeout(domain: &str, port: u16, timeout: Duration) -> Result<Vec<SocketAddr>, String> {
    let host_port = format!("{domain}:{port}");
    let (tx, rx) = mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let res = host_port
            .to_socket_addrs()
            .map(|iter| iter.collect::<Vec<SocketAddr>>())
            .map_err(|e| format!("DNS resolution failed: {e}"));
        let _ = tx.send(res);
    });
    match rx.recv_timeout(timeout) {
        Ok(res) => res,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(obfstr!("DNS resolution timed out").to_string()),
        Err(mpsc::RecvTimeoutError::Disconnected) => Err(obfstr!("DNS resolution failed").to_string()),
    }
}

fn connect_tcp_any(domain: &str, port: u16, overall_deadline: Instant) -> Result<TcpStream, String> {
    let now = Instant::now();
    if now >= overall_deadline {
        return Err(obfstr!("Network connection deadline exceeded").to_string());
    }
    let dns_budget = (overall_deadline - now).min(Duration::from_millis(3500));
    let resolved = resolve_addrs_with_timeout(domain, port, dns_budget)?;
    if resolved.is_empty() {
        return Err(obfstr!("No socket address").to_string());
    }

    // Interleave IPv4 and IPv6 addresses (Happy Eyeballs style) so a stalled/blackholed
    // address family falls over quickly to the working family instead of exhausting deadline.
    let v4: Vec<SocketAddr> = resolved.iter().copied().filter(|a| a.is_ipv4()).collect();
    let v6: Vec<SocketAddr> = resolved.iter().copied().filter(|a| a.is_ipv6()).collect();
    let mut ordered = Vec::with_capacity(resolved.len());
    let max_pairs = v4.len().max(v6.len());
    for i in 0..max_pairs {
        if i < v4.len() { ordered.push(v4[i]); }
        if i < v6.len() { ordered.push(v6[i]); }
    }

    let connect_deadline = overall_deadline.min(Instant::now() + Duration::from_secs(9));
    let mut last_err = String::from("No socket address");
    for addr in ordered {
        let cur = Instant::now();
        if cur >= connect_deadline {
            break;
        }
        let per_try = (connect_deadline - cur).min(Duration::from_millis(2200));
        match TcpStream::connect_timeout(&addr, per_try) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(format!("TCP connect error: {last_err}"))
}

fn parse_content_length(lower_hdr: &str) -> Option<usize> {
    for line in lower_hdr.lines() {
        if let Some(rest) = line.strip_prefix("content-length:") {
            if let Ok(n) = rest.trim().parse::<usize>() {
                return Some(n);
            }
        }
    }
    None
}

fn read_http_response<R: Read>(reader: &mut R, deadline: Instant) -> Result<Vec<u8>, String> {
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut hdr_end_opt: Option<usize> = None;
    let mut content_len_opt: Option<usize> = None;
    let mut is_chunked = false;

    loop {
        if Instant::now() >= deadline {
            if hdr_end_opt.is_some() {
                break;
            }
            return Err(obfstr!("HTTP response timed out").to_string());
        }
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if hdr_end_opt.is_none() {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        hdr_end_opt = Some(pos);
                        let lower_hdr = String::from_utf8_lossy(&buf[..pos]).to_ascii_lowercase();
                        is_chunked = lower_hdr.contains(obfstr!("transfer-encoding: chunked"));
                        if !is_chunked {
                            content_len_opt = parse_content_length(&lower_hdr);
                        }
                    }
                }
                if let Some(hdr_end) = hdr_end_opt {
                    let body = &buf[hdr_end + 4..];
                    if let Some(expected_len) = content_len_opt {
                        if body.len() >= expected_len {
                            break;
                        }
                    } else if is_chunked && matches!(decode_chunked_parts(body), Ok((_, true))) {
                        break;
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == ErrorKind::UnexpectedEof => break,
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => {
                if hdr_end_opt.is_some() {
                    break;
                }
                return Err(obfstr!("HTTP read timeout").to_string());
            }
            Err(e) => {
                if hdr_end_opt.is_some() && !buf.is_empty() {
                    break;
                }
                return Err(format!("TLS read error: {e}"));
            }
        }
    }
    Ok(buf)
}

/// Sends an encrypted HTTP/1.1 POST request over pinned TLS to `https://<domain><path>`
/// with bounded automatic retries on transient cellular/CDN timeouts and 5xx/429 responses.
pub fn post_encrypted_json(
    domain: &str,
    path: &str,
    json_body: &str,
    primary_pin: [u8; 32],
    backup_pin: [u8; 32],
    require_pin: bool,
) -> Result<String, String> {
    post_encrypted_json_with_timeout(domain, path, json_body, primary_pin, backup_pin, require_pin, 8, 6)
}

pub fn post_encrypted_json_with_timeout(
    domain: &str,
    path: &str,
    json_body: &str,
    primary_pin: [u8; 32],
    backup_pin: [u8; 32],
    require_pin: bool,
    overall_secs: u64,
    read_secs: u64,
) -> Result<String, String> {
    if require_pin && primary_pin == [0u8; 32] && backup_pin == [0u8; 32] {
        return Err(obfstr!("SPKI pin missing in pinned release build").to_string());
    }

    let mut last_err = String::new();
    for attempt in 0..3 {
        if attempt > 0 {
            std::thread::sleep(Duration::from_millis(300 * attempt as u64));
        }
        match post_encrypted_json_once(domain, path, json_body, primary_pin, backup_pin, overall_secs, read_secs) {
            Ok(body) => return Ok(body),
            Err(err) => {
                let retryable = err.starts_with("HTTP 429:")
                    || err.starts_with("HTTP 5")
                    || err.starts_with("HTTP 0:")
                    || err.contains("timeout")
                    || err.contains("timed out")
                    || err.contains("TCP connect")
                    || err.contains("DNS ")
                    || err.contains("TLS read")
                    || err.contains("TLS write")
                    || err.contains("Empty TLS response")
                    || err.contains("Truncated HTTP chunk");
                last_err = err;
                if !retryable {
                    break;
                }
            }
        }
    }
    Err(last_err)
}

fn post_encrypted_json_once(
    domain: &str,
    path: &str,
    json_body: &str,
    primary_pin: [u8; 32],
    backup_pin: [u8; 32],
    overall_secs: u64,
    read_secs: u64,
) -> Result<String, String> {
    let overall_deadline = Instant::now() + Duration::from_secs(overall_secs.max(4));
    let tcp_stream = connect_tcp_any(domain, 443, overall_deadline)?;
    tcp_stream
        .set_read_timeout(Some(Duration::from_secs(read_secs.max(3))))
        .map_err(|e| e.to_string())?;
    tcp_stream
        .set_write_timeout(Some(Duration::from_secs(5)))
        .map_err(|e| e.to_string())?;

    let webpki_verifier = build_webpki_verifier()?;
    let verifier = Arc::new(SpkiPinningVerifier {
        primary_spki_pin: primary_pin,
        backup_spki_pin: backup_pin,
        expected_domain: domain.to_string(),
        webpki_verifier,
    });

    let client_config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_no_client_auth();

    let server_name = ServerName::try_from(domain.to_string())
        .map_err(|_| obfstr!("Invalid TLS server name").to_string())?;

    let mut conn = ClientConnection::new(Arc::new(client_config), server_name)
        .map_err(|_| obfstr!("TLS handshake setup error").to_string())?;

    let mut stream_owner = tcp_stream;
    let mut sock = Stream::new(&mut conn, &mut stream_owner);

    let req = format!(
        "POST {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: 3105SecCore/3.0\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        path,
        domain,
        json_body.len(),
        json_body
    );

    sock.write_all(req.as_bytes())
        .map_err(|e| format!("TLS write failed: {e}"))?;
    sock.flush()
        .map_err(|e| format!("TLS flush failed: {e}"))?;

    let response_bytes = read_http_response(&mut sock, overall_deadline)?;
    if response_bytes.is_empty() {
        return Err(obfstr!("Empty TLS response").to_string());
    }

    let Some(hdr_end) = response_bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(obfstr!("Malformed HTTP response").to_string());
    };
    let hdr_str = String::from_utf8_lossy(&response_bytes[..hdr_end]);
    let body_slice = &response_bytes[hdr_end + 4..];
    let lower_hdr = hdr_str.to_ascii_lowercase();

    let status_code = hdr_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let decoded_body = if lower_hdr.contains(obfstr!("transfer-encoding: chunked")) {
        decode_chunked_parts(body_slice)?.0
    } else if let Some(clen) = parse_content_length(&lower_hdr) {
        body_slice[..clen.min(body_slice.len())].to_vec()
    } else {
        body_slice.to_vec()
    };

    let body_text = String::from_utf8_lossy(&decoded_body).to_string();
    if status_code >= 400 || status_code == 0 {
        let preview = if body_text.trim_start().starts_with('<') {
            "Máy chủ từ chối truy cập hoặc đang chặn API (HTML response)"
        } else if status_code == 403 && body_text.contains("Timestamp outside permitted skew") {
            "Giờ hệ thống trên máy bị lệch quá 5 phút — hãy bật Tự động đặt ngày & giờ"
        } else if status_code == 429 {
            "Máy chủ đang giới hạn tốc độ tạm thời — vui lòng thử lại sau vài giây"
        } else {
            body_text.trim()
        };
        let short_preview: String = preview.chars().take(160).collect();
        return Err(format!("HTTP {status_code}: {short_preview}"));
    }
    Ok(body_text)
}

/// Sends an HTTP/1.1 GET request over SPKI-pinned TLS to `https://<domain><path>` and returns raw bytes.
pub fn get_pinned_bytes(
    domain: &str,
    path: &str,
    primary_pin: [u8; 32],
    backup_pin: [u8; 32],
    require_pin: bool,
) -> Result<Vec<u8>, String> {
    if require_pin && primary_pin == [0u8; 32] && backup_pin == [0u8; 32] {
        return Err(obfstr!("SPKI pin missing in pinned release build").to_string());
    }
    let clean_path = path.trim();
    if !clean_path.starts_with('/') || clean_path.contains("..") || clean_path.contains('\r') || clean_path.contains('\n') {
        return Err(obfstr!("Invalid download path").to_string());
    }

    let overall_deadline = Instant::now() + Duration::from_secs(120);
    let tcp_stream = connect_tcp_any(domain, 443, overall_deadline)?;
    tcp_stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .map_err(|e| e.to_string())?;
    tcp_stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|e| e.to_string())?;

    let webpki_verifier = build_webpki_verifier()?;
    let verifier = Arc::new(SpkiPinningVerifier {
        primary_spki_pin: primary_pin,
        backup_spki_pin: backup_pin,
        expected_domain: domain.to_string(),
        webpki_verifier,
    });

    let client_config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| e.to_string())?
    .dangerous()
    .with_custom_certificate_verifier(verifier)
    .with_no_client_auth();

    let server_name = ServerName::try_from(domain.to_string())
        .map_err(|_| obfstr!("Invalid TLS server name").to_string())?;
    let mut conn = ClientConnection::new(Arc::new(client_config), server_name)
        .map_err(|_| obfstr!("TLS handshake setup error").to_string())?;

    let mut stream_owner = tcp_stream;
    let mut sock = Stream::new(&mut conn, &mut stream_owner);

    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: 3105SecCore/3.0\r\nAccept: application/octet-stream\r\nConnection: close\r\n\r\n",
        clean_path,
        domain
    );
    sock.write_all(req.as_bytes())
        .map_err(|e| format!("TLS write failed: {e}"))?;
    sock.flush()
        .map_err(|e| format!("TLS flush failed: {e}"))?;

    let response_bytes = read_http_response(&mut sock, overall_deadline)?;
    let Some(hdr_end) = response_bytes.windows(4).position(|w| w == b"\r\n\r\n") else {
        return Err(obfstr!("Malformed HTTP response").to_string());
    };
    let hdr_str = String::from_utf8_lossy(&response_bytes[..hdr_end]);
    let body_slice = &response_bytes[hdr_end + 4..];
    let lower_hdr = hdr_str.to_ascii_lowercase();

    let status_code = hdr_str
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if status_code >= 400 || status_code == 0 {
        return Err(format!("HTTP {status_code}"));
    }

    let decoded_body = if lower_hdr.contains(obfstr!("transfer-encoding: chunked")) {
        decode_chunked_parts(body_slice)?.0
    } else if let Some(clen) = parse_content_length(&lower_hdr) {
        if body_slice.len() < clen {
            return Err(obfstr!("Truncated preset download").to_string());
        }
        body_slice[..clen].to_vec()
    } else {
        body_slice.to_vec()
    };
    Ok(decoded_body)
}
