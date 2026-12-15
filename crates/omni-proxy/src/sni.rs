/// Result of inspecting the initial client bytes after `CONNECT`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SniInspection {
    /// Not a TLS handshake record (first byte != 0x16).
    NotTls,
    /// Valid TLS ClientHello with an extracted SNI hostname.
    ClientHelloSni(String),
    /// Valid TLS ClientHello without an SNI extension.
    ClientHelloNoSni,
    /// Malformed or truncated TLS ClientHello record.
    MalformedTls,
}

/// Zero-copy slice parser for TLS Record Layer -> ClientHello -> ServerName Indication (0x0000).
/// Operates on at most 1024 bytes of initial peeked client traffic without decrypting TLS.
pub fn inspect_tls_client_hello_sni(buf: &[u8]) -> SniInspection {
    if buf.is_empty() {
        return SniInspection::NotTls;
    }
    if buf[0] != 0x16 {
        return SniInspection::NotTls;
    }
    if buf.len() < 5 {
        return SniInspection::MalformedTls;
    }
    if buf[1] != 0x03 {
        return SniInspection::NotTls;
    }

    let record_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let payload_end = (5 + record_len).min(buf.len());
    let mut pos = 5;

    if pos + 4 > payload_end {
        return SniInspection::MalformedTls;
    }
    if buf[pos] != 0x01 {
        return SniInspection::NotTls;
    }
    let hs_len =
        ((buf[pos + 1] as usize) << 16) | ((buf[pos + 2] as usize) << 8) | (buf[pos + 3] as usize);
    pos += 4;
    let hs_end = (pos + hs_len).min(payload_end);

    if pos + 34 > hs_end {
        return SniInspection::MalformedTls;
    }
    pos += 34;

    if pos + 1 > hs_end {
        return SniInspection::MalformedTls;
    }
    let session_id_len = buf[pos] as usize;
    pos += 1;
    if pos + session_id_len > hs_end {
        return SniInspection::MalformedTls;
    }
    pos += session_id_len;

    if pos + 2 > hs_end {
        return SniInspection::MalformedTls;
    }
    let cipher_suites_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    if pos + cipher_suites_len > hs_end {
        return SniInspection::MalformedTls;
    }
    pos += cipher_suites_len;

    if pos + 1 > hs_end {
        return SniInspection::MalformedTls;
    }
    let comp_methods_len = buf[pos] as usize;
    pos += 1;
    if pos + comp_methods_len > hs_end {
        return SniInspection::MalformedTls;
    }
    pos += comp_methods_len;

    if pos == hs_end {
        return SniInspection::ClientHelloNoSni;
    }
    if pos + 2 > hs_end {
        return SniInspection::MalformedTls;
    }
    let extensions_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + extensions_len).min(hs_end);

    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let ext_len = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + ext_len > ext_end {
            return SniInspection::MalformedTls;
        }
        if ext_type == 0x0000 {
            let ext_data = &buf[pos..pos + ext_len];
            if ext_data.len() < 2 {
                return SniInspection::MalformedTls;
            }
            let list_len = u16::from_be_bytes([ext_data[0], ext_data[1]]) as usize;
            let mut list_pos = 2;
            let list_end = (2 + list_len).min(ext_data.len());
            while list_pos + 3 <= list_end {
                let name_type = ext_data[list_pos];
                let name_len =
                    u16::from_be_bytes([ext_data[list_pos + 1], ext_data[list_pos + 2]]) as usize;
                list_pos += 3;
                if list_pos + name_len > list_end {
                    return SniInspection::MalformedTls;
                }
                if name_type == 0x00 {
                    if let Ok(hostname) =
                        std::str::from_utf8(&ext_data[list_pos..list_pos + name_len])
                    {
                        return SniInspection::ClientHelloSni(hostname.to_ascii_lowercase());
                    } else {
                        return SniInspection::MalformedTls;
                    }
                }
                list_pos += name_len;
            }
        }
        pos += ext_len;
    }

    SniInspection::ClientHelloNoSni
}

/// Helper to construct a minimal standards-compliant TLS ClientHello packet containing an SNI extension.
pub fn build_tls_client_hello_with_sni(hostname: &str) -> Vec<u8> {
    let host_bytes = hostname.as_bytes();
    let sni_entry_len = 3 + host_bytes.len();
    let sni_ext_data_len = 2 + sni_entry_len;
    let extensions_total_len = 4 + sni_ext_data_len;

    let hs_body_len = 2 + 32 + 1 + 4 + 2 + 2 + extensions_total_len;
    let record_len = 4 + hs_body_len;

    let mut pkt = Vec::with_capacity(5 + record_len);
    pkt.push(0x16);
    pkt.extend_from_slice(&[0x03, 0x01]);
    pkt.extend_from_slice(&(record_len as u16).to_be_bytes());

    pkt.push(0x01);
    pkt.push(((hs_body_len >> 16) & 0xff) as u8);
    pkt.push(((hs_body_len >> 8) & 0xff) as u8);
    pkt.push((hs_body_len & 0xff) as u8);

    pkt.extend_from_slice(&[0x03, 0x03]);
    pkt.extend_from_slice(&[0xaa; 32]);
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
    pkt.extend_from_slice(&[0x01, 0x00]);

    pkt.extend_from_slice(&(extensions_total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(&(sni_ext_data_len as u16).to_be_bytes());
    pkt.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    pkt.push(0x00);
    pkt.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
    pkt.extend_from_slice(host_bytes);

    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sni_extraction() {
        let hello = build_tls_client_hello_with_sni("kite.zerodha.com");
        assert_eq!(
            inspect_tls_client_hello_sni(&hello),
            SniInspection::ClientHelloSni("kite.zerodha.com".to_string())
        );
    }

    #[test]
    fn test_non_tls_traffic() {
        let http = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(inspect_tls_client_hello_sni(http), SniInspection::NotTls);
    }
}
