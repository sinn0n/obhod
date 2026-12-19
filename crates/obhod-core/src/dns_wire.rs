use std::net::Ipv4Addr;

pub const QTYPE_A: u16 = 1;
pub const QTYPE_AAAA: u16 = 28;
pub const QCLASS_IN: u16 = 1;

/// Parsed question section from a DNS UDP packet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsQuestion {
    pub tx_id: u16,
    pub qname: String,
    pub qtype: u16,
}

/// Builds a standard recursive DNS A-record query packet (RFC 1035).
pub fn build_a_query(tx_id: u16, host: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(32 + host.len());
    pkt.extend_from_slice(&tx_id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00]); // RD = 1
    pkt.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    for label in host.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            continue;
        }
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&QTYPE_A.to_be_bytes());
    pkt.extend_from_slice(&QCLASS_IN.to_be_bytes());
    pkt
}

/// Builds a recursive DNS A-record query carrying an RFC 7871 EDNS0 Client Subnet (`/24`) option
/// so Geo-aware Smart-DNS servers can return non-RU/alternate egress proxy nodes.
pub fn build_a_query_with_ecs(tx_id: u16, host: &str, ecs_prefix_24: [u8; 3]) -> Vec<u8> {
    let mut pkt = build_a_query(tx_id, host);
    // ARCOUNT = 1
    pkt[10] = 0x00;
    pkt[11] = 0x01;
    // OPT pseudo-RR (RFC 6891 + RFC 7871): root name (0x00), TYPE=41, UDP payload=1232, flags=0
    pkt.push(0x00);
    pkt.extend_from_slice(&41u16.to_be_bytes());
    pkt.extend_from_slice(&1232u16.to_be_bytes());
    pkt.extend_from_slice(&0u32.to_be_bytes());
    // RDLENGTH = 11: OPTION-CODE=8 (ECS), OPTION-LEN=7, FAMILY=1 (IPv4), SRC=24, SCOPE=0, 3 octets
    pkt.extend_from_slice(&11u16.to_be_bytes());
    pkt.extend_from_slice(&8u16.to_be_bytes());
    pkt.extend_from_slice(&7u16.to_be_bytes());
    pkt.extend_from_slice(&1u16.to_be_bytes());
    pkt.push(24);
    pkt.push(0);
    pkt.extend_from_slice(&ecs_prefix_24);
    pkt
}

/// Builds a minimal A-record response for a given incoming query (for synthetic/loopback answers).
pub fn build_a_response(query: &[u8], ip: Ipv4Addr, ttl: u32) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let (_, after_qname) = skip_name(query, 12)?;
    if after_qname + 4 > query.len() {
        return None;
    }
    let question_end = after_qname + 4;
    let mut resp = Vec::with_capacity(question_end + 16);
    resp.extend_from_slice(&query[..2]); // same tx_id
    resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    resp.extend_from_slice(&[0x00, 0x01]); // ANCOUNT = 1
    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NS/AR = 0
    resp.extend_from_slice(&query[12..question_end]);

    // Answer: pointer to offset 12 (0xC00C), TYPE A, CLASS IN, TTL, RDLENGTH 4, IPv4
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&QTYPE_A.to_be_bytes());
    resp.extend_from_slice(&QCLASS_IN.to_be_bytes());
    resp.extend_from_slice(&ttl.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&ip.octets());
    Some(resp)
}

/// Builds an empty NOERROR response (used for AAAA queries when forcing IPv4 route).
pub fn build_empty_noerror_response(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let (_, after_qname) = skip_name(query, 12)?;
    if after_qname + 4 > query.len() {
        return None;
    }
    let question_end = after_qname + 4;
    let mut resp = Vec::with_capacity(question_end);
    resp.extend_from_slice(&query[..2]);
    resp.extend_from_slice(&[0x81, 0x80]); // QR=1, RD=1, RA=1, NOERROR
    resp.extend_from_slice(&[0x00, 0x01]); // QDCOUNT = 1
    resp.extend_from_slice(&[0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // AN/NS/AR = 0
    resp.extend_from_slice(&query[12..question_end]);
    Some(resp)
}

/// Parses the first question (`tx_id`, lowercase `qname`, `qtype`) from a DNS packet.
pub fn parse_question(packet: &[u8]) -> Option<DnsQuestion> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]);
    if qdcount == 0 {
        return None;
    }
    let tx_id = u16::from_be_bytes([packet[0], packet[1]]);
    let (qname, next) = read_name(packet, 12)?;
    if next + 4 > packet.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
    Some(DnsQuestion {
        tx_id,
        qname: qname.to_ascii_lowercase(),
        qtype,
    })
}

/// Rewrites the 16-bit transaction ID of a DNS reply packet.
pub fn rewrite_tx_id(packet: &mut [u8], new_id: u16) {
    if packet.len() >= 2 {
        let b = new_id.to_be_bytes();
        packet[0] = b[0];
        packet[1] = b[1];
    }
}

/// Extracts all IPv4 A records `(ip, ttl)` from a DNS response packet.
pub fn extract_a_records(packet: &[u8]) -> Vec<(Ipv4Addr, u32)> {
    let mut out = Vec::new();
    if packet.len() < 12 {
        return out;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12;

    for _ in 0..qdcount {
        let Some((_, next)) = skip_name(packet, pos) else {
            return out;
        };
        if next + 4 > packet.len() {
            return out;
        }
        pos = next + 4;
    }

    for _ in 0..ancount {
        let Some((_, next)) = skip_name(packet, pos) else {
            return out;
        };
        if next + 10 > packet.len() {
            return out;
        }
        let rtype = u16::from_be_bytes([packet[next], packet[next + 1]]);
        let rclass = u16::from_be_bytes([packet[next + 2], packet[next + 3]]);
        let ttl = u32::from_be_bytes([
            packet[next + 4],
            packet[next + 5],
            packet[next + 6],
            packet[next + 7],
        ]);
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > packet.len() {
            return out;
        }
        if rtype == QTYPE_A && rclass == QCLASS_IN && rdlen == 4 {
            out.push((
                Ipv4Addr::new(
                    packet[rdata_start],
                    packet[rdata_start + 1],
                    packet[rdata_start + 2],
                    packet[rdata_start + 3],
                ),
                ttl,
            ));
        }
        pos = rdata_end;
    }

    out
}

/// Clamps TTL of every answer record to `<= max_ttl` so a passthrough or stale answer
/// never pins Windows DNS Client cache for an hour.
pub fn clamp_answer_ttls(packet: &mut [u8], max_ttl: u32) {
    if packet.len() < 12 {
        return;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    let mut pos = 12;

    for _ in 0..qdcount {
        let Some((_, next)) = skip_name(packet, pos) else {
            return;
        };
        if next + 4 > packet.len() {
            return;
        }
        pos = next + 4;
    }

    for _ in 0..ancount {
        let Some((_, next)) = skip_name(packet, pos) else {
            return;
        };
        if next + 10 > packet.len() {
            return;
        }
        let ttl_off = next + 4;
        let cur_ttl = u32::from_be_bytes([
            packet[ttl_off],
            packet[ttl_off + 1],
            packet[ttl_off + 2],
            packet[ttl_off + 3],
        ]);
        if cur_ttl > max_ttl {
            packet[ttl_off..ttl_off + 4].copy_from_slice(&max_ttl.to_be_bytes());
        }
        let rdlen = u16::from_be_bytes([packet[next + 8], packet[next + 9]]) as usize;
        let rdata_end = next + 10 + rdlen;
        if rdata_end > packet.len() {
            return;
        }
        pos = rdata_end;
    }
}

fn skip_name(packet: &[u8], mut pos: usize) -> Option<(usize, usize)> {
    let start = pos;
    let mut steps = 0;
    while pos < packet.len() {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            return Some((start, pos + 1));
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            return Some((start, pos + 2));
        }
        pos += 1 + (len as usize);
    }
    None
}

fn read_name(packet: &[u8], mut pos: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut end_pos = pos;
    let mut steps = 0;

    while pos < packet.len() {
        steps += 1;
        if steps > 128 {
            return None;
        }
        let len = packet[pos];
        if len == 0 {
            if !jumped {
                end_pos = pos + 1;
            }
            break;
        }
        if (len & 0xC0) == 0xC0 {
            if pos + 1 >= packet.len() {
                return None;
            }
            let ptr_off = (((len & 0x3F) as usize) << 8) | (packet[pos + 1] as usize);
            if !jumped {
                end_pos = pos + 2;
                jumped = true;
            }
            pos = ptr_off;
            continue;
        }
        let label_start = pos + 1;
        let label_end = label_start + (len as usize);
        if label_end > packet.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&packet[label_start..label_end]).into_owned());
        pos = label_end;
    }

    Some((labels.join("."), end_pos))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_query_response_and_ttl_clamp() {
        let q = build_a_query(0x1234, "cloudcode-pa.googleapis.com");
        let parsed = parse_question(&q).unwrap();
        assert_eq!(parsed.tx_id, 0x1234);
        assert_eq!(parsed.qname, "cloudcode-pa.googleapis.com");
        assert_eq!(parsed.qtype, QTYPE_A);

        let mut resp = build_a_response(&q, Ipv4Addr::new(45, 155, 204, 190), 3600).unwrap();
        let recs = extract_a_records(&resp);
        assert_eq!(recs, vec![(Ipv4Addr::new(45, 155, 204, 190), 3600)]);

        clamp_answer_ttls(&mut resp, 15);
        rewrite_tx_id(&mut resp, 0xABCD);
        assert_eq!(u16::from_be_bytes([resp[0], resp[1]]), 0xABCD);
        assert_eq!(
            extract_a_records(&resp),
            vec![(Ipv4Addr::new(45, 155, 204, 190), 15)]
        );
    }
}
