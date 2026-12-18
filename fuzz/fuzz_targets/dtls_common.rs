// Shared by the DTLS targets: datagrams prefixed by their 16-bit length;
// a zero length advances the clock by one second (retransmissions,
// timeouts).

pub(crate) fn drive(
    c: &mut tls_proto::dtls::DtlsConnection,
    mut rest: &[u8],
    now: &mut std::time::Instant,
) {
    let mut out = Vec::new();
    while let [a, b, tail @ ..] = rest {
        let n = usize::from(u16::from_be_bytes([*a, *b])).min(tail.len());
        let (d, tail) = tail.split_at(n);
        rest = tail;
        if n == 0 {
            *now += std::time::Duration::from_secs(1);
            c.handle_timeout(*now);
        } else {
            c.recv(*now, d);
        }
        while c.poll_transmit(*now, &mut out).is_some() {}
        let _ = c.recv_datagram();
        if c.is_closed() {
            break;
        }
    }
}
