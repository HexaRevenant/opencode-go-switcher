//! Windows Rune peer-ownership verification and TCP table parsing.

use crate::receiver::Reason;

const ESTABLISHED: u32 = 5;

/// Return whether an ownership table contains the exact connected peer tuple.
///
/// The table format matches `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)`:
/// a little-endian row count followed by `MIB_TCPROW_OWNER_PID` (24 bytes) or
/// `MIB_TCP6ROW_OWNER_PID` (56 byte) entries. The connected socket's peer
/// endpoint must appear as the row's local endpoint and the socket's local
/// endpoint as the row's remote endpoint, established, owned by `pid`.
pub(crate) fn table_contains_peer(
    raw: &[u8],
    is_v6: bool,
    pid: u32,
    peer_ip: &[u8],
    peer_port: u16,
    local_ip: &[u8],
    local_port: u16,
) -> Result<bool, Reason> {
    let address_len = if is_v6 { 16 } else { 4 };
    if peer_ip.len() != address_len || local_ip.len() != address_len {
        return Err(Reason::ServiceUnavailable);
    }
    if raw.len() < 4 {
        return Err(Reason::ServiceUnavailable);
    }
    let count = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let row_size: usize = if is_v6 { 56 } else { 24 };
    let count = usize::try_from(count).map_err(|_| Reason::ServiceUnavailable)?;
    let required = count
        .checked_mul(row_size)
        .and_then(|rows| rows.checked_add(4))
        .ok_or(Reason::ServiceUnavailable)?;
    if raw.len() < required {
        return Err(Reason::ServiceUnavailable);
    }
    for index in 0..count {
        let start = 4 + index * row_size;
        let row = &raw[start..start + row_size];
        let (state, local, local_port_bytes, remote, remote_port_bytes, owner) = if is_v6 {
            (
                read_u32(row, 48),
                &row[0..16],
                [row[20], row[21]],
                &row[24..40],
                [row[44], row[45]],
                read_u32(row, 52),
            )
        } else {
            (
                read_u32(row, 0),
                &row[4..8],
                [row[8], row[9]],
                &row[12..16],
                [row[16], row[17]],
                read_u32(row, 20),
            )
        };
        if state == ESTABLISHED
            && owner == pid
            && local == peer_ip
            && remote == local_ip
            && u16::from_be_bytes(local_port_bytes) == peer_port
            && u16::from_be_bytes(remote_port_bytes) == local_port
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn read_u32(row: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        row[offset],
        row[offset + 1],
        row[offset + 2],
        row[offset + 3],
    ])
}

#[cfg(windows)]
mod native {
    use super::table_contains_peer;
    use crate::receiver::Reason;
    use std::net::{IpAddr, TcpStream};
    use std::ptr;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, TCP_TABLE_OWNER_PID_ALL,
    };

    const AF_INET: u32 = 2;
    const AF_INET6: u32 = 23;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    fn ip_bytes(address: IpAddr) -> Vec<u8> {
        match address {
            IpAddr::V4(address) => address.octets().to_vec(),
            IpAddr::V6(address) => address.octets().to_vec(),
        }
    }

    fn query_table(
        af: u32,
        is_v6: bool,
        pid: u32,
        peer_ip: &[u8],
        peer_port: u16,
        local_ip: &[u8],
        local_port: u16,
    ) -> Result<bool, Reason> {
        let mut size: u32 = 0;
        let initial = unsafe {
            GetExtendedTcpTable(
                ptr::null_mut(),
                &mut size,
                0,
                af,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if initial != 0 && initial != ERROR_INSUFFICIENT_BUFFER {
            return Err(Reason::ServiceUnavailable);
        }
        if size < 4 {
            return Err(Reason::ServiceUnavailable);
        }
        for _ in 0..4 {
            let mut buffer = vec![0u8; size as usize];
            let mut actual = size;
            let status = unsafe {
                GetExtendedTcpTable(
                    buffer.as_mut_ptr().cast(),
                    &mut actual,
                    0,
                    af,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                )
            };
            if status == 0 {
                let length = (actual as usize).min(buffer.len());
                if length < 4 {
                    return Err(Reason::ServiceUnavailable);
                }
                return table_contains_peer(
                    &buffer[..length],
                    is_v6,
                    pid,
                    peer_ip,
                    peer_port,
                    local_ip,
                    local_port,
                );
            }
            if status == ERROR_INSUFFICIENT_BUFFER && actual > size {
                size = actual;
                continue;
            }
            return Err(Reason::ServiceUnavailable);
        }
        Err(Reason::ServiceUnavailable)
    }

    pub(crate) fn verify_peer(
        stream: &TcpStream,
        pid: u64,
        deadline: Instant,
    ) -> Result<(), Reason> {
        let peer = stream.peer_addr().map_err(|_| Reason::ServiceUnavailable)?;
        let local = stream
            .local_addr()
            .map_err(|_| Reason::ServiceUnavailable)?;
        let is_v6 = peer.is_ipv6();
        if local.is_ipv6() != is_v6 {
            return Err(Reason::ServiceUnavailable);
        }
        if !peer.ip().is_loopback() || !local.ip().is_loopback() {
            return Err(Reason::ServiceUnavailable);
        }
        let peer_ip = ip_bytes(peer.ip());
        let local_ip = ip_bytes(local.ip());
        let pid = u32::try_from(pid).map_err(|_| Reason::ServiceUnavailable)?;
        let af = if is_v6 { AF_INET6 } else { AF_INET };
        loop {
            match query_table(
                af,
                is_v6,
                pid,
                &peer_ip,
                peer.port(),
                &local_ip,
                local.port(),
            )? {
                true if crate::receiver::windows::process_has_current_user(pid) => return Ok(()),
                true => return Err(Reason::ServiceUnavailable),
                false => {}
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Reason::ServiceUnavailable);
            }
            let remaining = deadline.saturating_duration_since(now);
            std::thread::sleep(remaining.min(Duration::from_millis(10)));
        }
    }
}

#[cfg(windows)]
pub(crate) use self::native::verify_peer;

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(row: &mut [u8], offset: usize, value: u32) {
        row[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_port(row: &mut [u8], offset: usize, port: u16) {
        row[offset..offset + 2].copy_from_slice(&port.to_be_bytes());
        row[offset + 2..offset + 4].copy_from_slice(&[0, 0]);
    }

    fn table(rows: &[Vec<u8>]) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend_from_slice(&(rows.len() as u32).to_le_bytes());
        for row in rows {
            raw.extend_from_slice(row);
        }
        raw
    }

    fn v4_row(
        state: u32,
        local: [u8; 4],
        local_port: u16,
        remote: [u8; 4],
        remote_port: u16,
        owner: u32,
    ) -> Vec<u8> {
        let mut row = vec![0u8; 24];
        put_u32(&mut row, 0, state);
        row[4..8].copy_from_slice(&local);
        put_port(&mut row, 8, local_port);
        row[12..16].copy_from_slice(&remote);
        put_port(&mut row, 16, remote_port);
        put_u32(&mut row, 20, owner);
        row
    }

    fn v6_row(
        state: u32,
        local: [u8; 16],
        local_port: u16,
        remote: [u8; 16],
        remote_port: u16,
        owner: u32,
    ) -> Vec<u8> {
        let mut row = vec![0u8; 56];
        row[0..16].copy_from_slice(&local);
        put_port(&mut row, 20, local_port);
        row[24..40].copy_from_slice(&remote);
        put_port(&mut row, 44, remote_port);
        put_u32(&mut row, 48, state);
        put_u32(&mut row, 52, owner);
        row
    }

    #[test]
    fn ipv4_table_requires_exact_reversed_established_tuple_and_owner() {
        let peer = [127, 0, 0, 1];
        let local = [127, 0, 0, 1];
        let matching = table(&[v4_row(5, peer, 41000, local, 52000, 77)]);
        assert_eq!(
            table_contains_peer(&matching, false, 77, &peer, 41000, &local, 52000),
            Ok(true)
        );
        let wrong_owner = table(&[v4_row(5, peer, 41000, local, 52000, 78)]);
        assert_eq!(
            table_contains_peer(&wrong_owner, false, 77, &peer, 41000, &local, 52000),
            Ok(false)
        );
        let wrong_state = table(&[v4_row(4, peer, 41000, local, 52000, 77)]);
        assert_eq!(
            table_contains_peer(&wrong_state, false, 77, &peer, 41000, &local, 52000),
            Ok(false)
        );
        let reversed = table(&[v4_row(5, local, 52000, peer, 41000, 77)]);
        assert_eq!(
            table_contains_peer(&reversed, false, 77, &peer, 41000, &local, 52000),
            Ok(false)
        );
        let empty = table(&[]);
        assert_eq!(
            table_contains_peer(&empty, false, 77, &peer, 41000, &local, 52000),
            Ok(false)
        );
        let truncated = table(&[vec![0u8; 23]]);
        assert_eq!(
            table_contains_peer(&truncated, false, 77, &peer, 41000, &local, 52000),
            Err(Reason::ServiceUnavailable)
        );
        let short = vec![0u8; 3];
        assert_eq!(
            table_contains_peer(&short, false, 77, &peer, 41000, &local, 52000),
            Err(Reason::ServiceUnavailable)
        );
    }

    #[test]
    fn ipv6_table_requires_exact_reversed_established_tuple_and_owner() {
        let mut loopback = [0u8; 16];
        loopback[15] = 1;
        let matching = table(&[v6_row(5, loopback, 41001, loopback, 52001, 88)]);
        assert_eq!(
            table_contains_peer(&matching, true, 88, &loopback, 41001, &loopback, 52001),
            Ok(true)
        );
        let wrong_owner = table(&[v6_row(5, loopback, 41001, loopback, 52001, 89)]);
        assert_eq!(
            table_contains_peer(&wrong_owner, true, 88, &loopback, 41001, &loopback, 52001),
            Ok(false)
        );
        let wrong_port = table(&[v6_row(5, loopback, 41002, loopback, 52001, 88)]);
        assert_eq!(
            table_contains_peer(&wrong_port, true, 88, &loopback, 41001, &loopback, 52001),
            Ok(false)
        );
        let truncated = table(&[vec![0u8; 55]]);
        assert_eq!(
            table_contains_peer(&truncated, true, 88, &loopback, 41001, &loopback, 52001),
            Err(Reason::ServiceUnavailable)
        );
    }
}
