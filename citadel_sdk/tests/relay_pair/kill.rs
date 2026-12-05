//! Cutting a UDP path at the OS level, for the tests that lose a direct route on purpose.

/// Cuts a UDP path at the OS level: every descriptor in this process bound to `addr`'s port
/// is atomically replaced (`dup2`) by a fresh, unregistered socket on another port. The owner
/// keeps its descriptor number but nothing arrives on it again, and what it sends leaves from
/// a port nobody knows, which is what a dead network path looks like from both ends. Returns
/// how many descriptors were replaced.
#[cfg(unix)]
pub fn kill_udp_socket(addr: std::net::SocketAddr) -> usize {
    use std::mem::{size_of, zeroed};
    let family = if addr.is_ipv4() {
        libc::AF_INET
    } else {
        libc::AF_INET6
    };
    let max_fd = unsafe {
        let mut limit: libc::rlimit = zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) == 0 {
            (limit.rlim_cur as i64).min(65_536) as i32
        } else {
            4096
        }
    };
    let mut replaced = 0;
    for fd in 0..max_fd {
        // SAFETY: getsockname/getsockopt only write into the buffers passed with their sizes;
        // an fd that is not a socket (or not open) makes them fail, and it is skipped.
        let bound_here = unsafe {
            let mut storage: libc::sockaddr_storage = zeroed();
            let mut len = size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if libc::getsockname(fd, &mut storage as *mut _ as *mut libc::sockaddr, &mut len) != 0
                || storage.ss_family as i32 != family
            {
                continue;
            }
            let mut kind: libc::c_int = 0;
            let mut kind_len = size_of::<libc::c_int>() as libc::socklen_t;
            if libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                &mut kind as *mut _ as *mut libc::c_void,
                &mut kind_len,
            ) != 0
                || kind != libc::SOCK_DGRAM
            {
                continue;
            }
            let port = if family == libc::AF_INET {
                (*(&storage as *const _ as *const libc::sockaddr_in)).sin_port
            } else {
                (*(&storage as *const _ as *const libc::sockaddr_in6)).sin6_port
            };
            u16::from_be(port) == addr.port()
        };
        if !bound_here {
            continue;
        }
        let bind_to = std::net::SocketAddr::new(addr.ip(), 0);
        let replacement = std::net::UdpSocket::bind(bind_to).expect("replacement socket");
        replacement.set_nonblocking(true).unwrap();
        use std::os::fd::AsRawFd;
        // SAFETY: `fd` is an open socket in this process; dup2 atomically points it at the
        // replacement, and `replacement` is closed on drop, leaving `fd` its only reference.
        assert!(unsafe { libc::dup2(replacement.as_raw_fd(), fd) } == fd);
        replaced += 1;
    }
    replaced
}
