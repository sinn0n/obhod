use std::io;
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::netif::current_network_context;

const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;
/// Winsock `IP_UNICAST_IF` and `IPV6_UNICAST_IF` share option value 31.
const UNICAST_IF: i32 = 31;

#[link(name = "ws2_32")]
extern "system" {
    fn setsockopt(
        s: usize,
        level: i32,
        optname: i32,
        optval: *const u8,
        optlen: i32,
    ) -> i32;
}

/// Returns the physical ISP interface index to pin Antigravity Smart-DNS & reference DNS
/// sockets onto when a VPN tunnel holds the routing table, or `0` when no VPN is active.
pub fn current_isp_pin_if_index() -> u32 {
    let ctx = current_network_context();
    if ctx.vpn_detected.is_some() {
        ctx.physical_if_index.unwrap_or(0)
    } else {
        0
    }
}

/// Connects a TCP socket to `addr` within `timeout`, optionally pinned to `if_index` via
/// Windows `IP_UNICAST_IF` / `IPV6_UNICAST_IF` BEFORE `connect()` so an active VPN tunnel
/// cannot intercept Smart-DNS queries or ISP-scoped egress connections.
pub fn connect_tcp_pinned(
    addr: SocketAddr,
    timeout: Duration,
    if_index: u32,
) -> io::Result<TcpStream> {
    if if_index == 0 {
        return TcpStream::connect_timeout(&addr, timeout);
    }

    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    apply_unicast_if(&sock, addr.is_ipv6(), if_index)?;
    sock.connect_timeout(&SockAddr::from(addr), timeout)?;
    Ok(sock.into())
}

/// Creates an IPv4 UDP socket optionally pinned to `if_index` via `IP_UNICAST_IF` so DNS
/// queries (`8.8.8.8`, `1.1.1.1`, or custom UDP Smart-DNS) bypass active VPN Fake-IP interception.
pub fn bind_udp_v4_pinned(if_index: u32) -> io::Result<UdpSocket> {
    if if_index == 0 {
        return UdpSocket::bind("0.0.0.0:0");
    }

    let sock = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    apply_unicast_if(&sock, false, if_index)?;
    let bind_addr: SocketAddr = "0.0.0.0:0".parse().expect("valid IPv4 bind addr");
    sock.bind(&SockAddr::from(bind_addr))?;
    Ok(sock.into())
}

fn apply_unicast_if(sock: &Socket, is_v6: bool, if_index: u32) -> io::Result<()> {
    // Winsock quirk: IPv4 IP_UNICAST_IF takes network byte order; IPv6 takes host byte order.
    let (level, value) = if is_v6 {
        (IPPROTO_IPV6, if_index)
    } else {
        (IPPROTO_IP, if_index.to_be())
    };
    let rc = unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            level,
            UNICAST_IF,
            (&value as *const u32).cast::<u8>(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn unpinned_tcp_connect_works_on_loopback() {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let addr = listener.local_addr().unwrap();
        let stream = connect_tcp_pinned(addr, Duration::from_secs(2), 0);
        assert!(stream.is_ok());
    }

    #[test]
    fn unpinned_udp_bind_succeeds() {
        let sock = bind_udp_v4_pinned(0);
        assert!(sock.is_ok());
    }
}
