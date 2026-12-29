//! UDP and TCP sockets on one port of every local address, held exclusively: a
//! foreign listener on `127.0.0.1` or `::1` would otherwise take the
//! connections of a test on Windows and reset them.
use super::*;
use socket2::{Domain, Protocol, Socket, Type};

const ATTEMPTS: usize = 16;

pub(in crate::server) fn ipv4_pair() -> io::Result<(UdpSocket, TcpListener)> {
    pair(std::net::Ipv4Addr::UNSPECIFIED.into(), None)
}

pub(in crate::server) fn ipv6_pair(
    udp_only: bool,
    tcp_only: bool,
) -> io::Result<(UdpSocket, TcpListener)> {
    pair(
        std::net::Ipv6Addr::UNSPECIFIED.into(),
        Some((udp_only, tcp_only)),
    )
}

/// UDP selects the port. Only a port collision is retried, on a random dynamic
/// port: the OS hands out ephemeral ports almost sequentially, so retrying port
/// 0 stays inside one reserved band (Windows WSAEACCES on a TCP-only block).
fn pair(
    ip: std::net::IpAddr,
    only_v6: Option<(bool, bool)>,
) -> io::Result<(UdpSocket, TcpListener)> {
    let mut port = 0;
    for attempt in 1..=ATTEMPTS {
        let bound =
            bind(SocketAddr::new(ip, port), Type::DGRAM, only_v6.map(|o| o.0)).and_then(|udp| {
                let addr = udp.local_addr()?.as_socket().expect("IP socket");
                Ok((udp, bind(addr, Type::STREAM, only_v6.map(|o| o.1))?))
            });
        match bound {
            Ok((udp, tcp)) => {
                tcp.listen(8)?;
                return Ok((
                    UdpSocket::from_std(udp.into())?,
                    TcpListener::from_std(tcp.into())?,
                ));
            }
            Err(error) if attempt < ATTEMPTS && port_collision(&error) => {
                port = random_dynamic_port();
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("the last attempt returns its own error")
}

fn bind(addr: SocketAddr, kind: Type, only_v6: Option<bool>) -> io::Result<Socket> {
    let protocol = if kind == Type::STREAM {
        Protocol::TCP
    } else {
        Protocol::UDP
    };
    let socket = Socket::new(Domain::for_address(addr), kind, Some(protocol))?;
    if let Some(only_v6) = only_v6 {
        socket.set_only_v6(only_v6)?;
    }
    socket_options::set_exclusive(&socket)?;
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Counterfactual: without the exclusive option both binds succeed on Windows
/// and the client reaches the foreign listener.
#[test]
fn a_port_held_on_a_specific_address_is_refused() {
    for (specific, wildcard) in [("127.0.0.1:0", "0.0.0.0"), ("[::1]:0", "::")] {
        let foreign = std::net::TcpListener::bind(specific).unwrap();
        let port = foreign.local_addr().unwrap().port();
        let addr = SocketAddr::new(wildcard.parse().unwrap(), port);
        let error = bind(addr, Type::STREAM, None)
            .and_then(|socket| socket.listen(8))
            .expect_err("the port is taken");
        assert!(port_collision(&error), "{specific}: {error}");
    }
}
