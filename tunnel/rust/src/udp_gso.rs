//! Linux/Android UDP segmentation offload support.
//!
//! UDP_SEGMENT is attached to an individual `sendmsg` call so ordinary UDP
//! datagrams on the same socket keep their existing semantics.

use std::io;
use std::net::{SocketAddr, UdpSocket as StdUdpSocket};

use tokio::io::unix::AsyncFd;

pub(crate) const MAX_SEGMENTS: usize = 64;
pub(crate) const MIN_SEGMENT_SIZE: usize = 1024;
pub(crate) const MAX_UDP_PAYLOAD_SIZE: usize = 65_507;

#[cfg(any(target_os = "android", target_os = "linux"))]
const UDP_SEGMENT: libc::c_int = 103;

/// Send a scatter/gather UDP super-packet with per-call UDP_SEGMENT metadata.
/// The caller must pass at least two datagrams, all with `segment_size` bytes
/// except for an optional shorter final datagram.
pub(crate) async fn send_segment_batch(
    socket: &AsyncFd<StdUdpSocket>,
    endpoint: SocketAddr,
    datagrams: &[&[u8]],
    segment_size: u16,
) -> io::Result<usize> {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    {
        loop {
            let mut readiness = socket.writable().await?;
            match readiness.try_io(|inner| {
                send_segment_batch_now(inner.get_ref(), endpoint, datagrams, segment_size)
            }) {
                Ok(result) => return result,
                Err(_) => continue,
            }
        }
    }

    #[cfg(not(any(target_os = "android", target_os = "linux")))]
    {
        let _ = (socket, endpoint, datagrams, segment_size);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "UDP segmentation offload is only available on Linux and Android",
        ))
    }
}

#[cfg(any(target_os = "android", target_os = "linux"))]
fn send_segment_batch_now(
    socket: &StdUdpSocket,
    endpoint: SocketAddr,
    datagrams: &[&[u8]],
    segment_size: u16,
) -> io::Result<usize> {
    validate_batch(datagrams, segment_size)?;

    use std::mem::{align_of, size_of};
    use std::os::fd::AsRawFd;

    use socket2::SockAddr;

    // Ancillary data must be aligned for cmsghdr. 16 bytes covers both 32-bit
    // and 64-bit Linux/Android ABIs supported by this project.
    #[repr(C, align(16))]
    struct ControlBuffer([u8; 32]);

    let address = SockAddr::from(endpoint);
    let mut iovecs: Vec<libc::iovec> = datagrams
        .iter()
        .map(|datagram| libc::iovec {
            iov_base: datagram.as_ptr().cast_mut().cast(),
            iov_len: datagram.len(),
        })
        .collect();
    let mut control = ControlBuffer([0; 32]);
    let alignment = align_of::<usize>();
    let header_size = size_of::<libc::cmsghdr>();
    let data_offset = (header_size + alignment - 1) & !(alignment - 1);
    let cmsg_len = data_offset + size_of::<u16>();
    let control_len = (cmsg_len + alignment - 1) & !(alignment - 1);

    if control_len > control.0.len() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP_SEGMENT control message does not fit its buffer",
        ));
    }

    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = address.as_ptr().cast_mut().cast();
    message.msg_namelen = address.len();
    message.msg_iov = iovecs.as_mut_ptr();
    message.msg_iovlen = iovecs.len() as _;
    message.msg_control = control.0.as_mut_ptr().cast();
    message.msg_controllen = control_len as _;

    // SAFETY: The aligned control buffer has enough space for one cmsghdr and
    // its u16 payload; all pointers in `message` refer to live values for the
    // duration of sendmsg. The socket remains owned by AsyncFd and is
    // nonblocking, while its readiness guard handles EAGAIN.
    unsafe {
        let header = control.0.as_mut_ptr().cast::<libc::cmsghdr>();
        (*header).cmsg_len = cmsg_len as _;
        (*header).cmsg_level = libc::IPPROTO_UDP;
        (*header).cmsg_type = UDP_SEGMENT;
        control
            .0
            .as_mut_ptr()
            .add(data_offset)
            .cast::<u16>()
            .write_unaligned(segment_size);
    }

    // SAFETY: `message` points to valid sockaddr, iovec and control-message
    // storage above, all of which remain alive until this call returns.
    let written = unsafe { libc::sendmsg(socket.as_raw_fd(), &message, 0) };
    if written < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(written as usize)
    }
}

fn validate_batch(datagrams: &[&[u8]], segment_size: u16) -> io::Result<()> {
    let segment_size = usize::from(segment_size);
    if datagrams.len() < 2 || datagrams.len() > MAX_SEGMENTS || segment_size == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP_SEGMENT requires between two and 64 non-empty datagrams",
        ));
    }

    if datagrams[..datagrams.len() - 1]
        .iter()
        .any(|datagram| datagram.len() != segment_size)
        || datagrams
            .last()
            .is_none_or(|datagram| datagram.is_empty() || datagram.len() > segment_size)
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP_SEGMENT datagrams must have equal size except for a shorter final datagram",
        ));
    }

    let total_size = datagrams.iter().try_fold(0usize, |total, datagram| {
        total.checked_add(datagram.len())
    });
    if total_size.is_none_or(|total| total > MAX_UDP_PAYLOAD_SIZE || total <= segment_size) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "UDP_SEGMENT super-packet exceeds the UDP payload limit",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::size_of;

    #[test]
    fn rejects_batches_that_do_not_match_udp_segment_boundaries() {
        let full = [0u8; 1200];
        let short = [0u8; 900];
        let too_short = [0u8; 700];

        assert!(validate_batch(&[&full[..], &full[..], &short[..]], 1200).is_ok());
        assert!(validate_batch(&[&full[..], &short[..], &full[..]], 1200).is_err());
        assert!(validate_batch(&[&full[..], &too_short[..]], 1200).is_ok());
        assert!(validate_batch(&[&full[..]], 1200).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn udp_segment_cmsg_preserves_datagram_boundaries_on_loopback() {
        use std::os::fd::AsRawFd;
        use std::time::Duration;

        let receiver = StdUdpSocket::bind("127.0.0.1:0").unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let sender = StdUdpSocket::bind("127.0.0.1:0").unwrap();

        // A zero segment size is a no-op probe: it verifies that the kernel
        // recognizes UDP_SEGMENT without leaving segmentation enabled for
        // ordinary sends on this socket.
        let disabled_segment_size: libc::c_int = 0;
        let probe = unsafe {
            libc::setsockopt(
                sender.as_raw_fd(),
                libc::IPPROTO_UDP,
                UDP_SEGMENT,
                (&disabled_segment_size as *const libc::c_int).cast(),
                size_of::<libc::c_int>() as _,
            )
        };
        if probe < 0 {
            let error = io::Error::last_os_error();
            if matches!(
                error.raw_os_error(),
                Some(libc::EINVAL)
                    | Some(libc::ENOPROTOOPT)
                    | Some(libc::EOPNOTSUPP)
                    | Some(libc::ENOSYS)
            ) {
                eprintln!("skipping UDP_SEGMENT loopback test: {error}");
                return;
            }
            panic!("unexpected UDP_SEGMENT probe failure: {error}");
        }

        let first = vec![0x31; 1200];
        let second = vec![0x52; 1200];
        let short_last = vec![0x73; 900];
        let datagrams: [&[u8]; 3] = [&first, &second, &short_last];
        let written = send_segment_batch_now(
            &sender,
            receiver.local_addr().unwrap(),
            &datagrams,
            1200,
        )
        .unwrap_or_else(|error| panic!("UDP_SEGMENT send failed after a successful probe: {error}"));
        assert_eq!(written, first.len() + second.len() + short_last.len());

        for expected in [&first[..], &second[..], &short_last[..]] {
            let mut received = [0u8; 1500];
            let (length, source) = receiver.recv_from(&mut received).unwrap();
            assert_eq!(source, sender.local_addr().unwrap());
            assert_eq!(&received[..length], expected);
        }
    }
}
