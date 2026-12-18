//! Clean-room Classic Bluetooth (BR/EDR) HCI controller state for dual-mode ESP32 (mode 2 / 3).
//!
//! Handles Bluedroid / Arduino `BluetoothSerial` discovery, ACL connection lifecycle,
//! Legacy PIN (`1234` for LEGO EV3 / NXT) and SSP Just Works pairing, encryption,
//! and L2CAP/SDP/RFCOMM ACL packet routing on handles `0x0080..=0x0083`.
use super::opcodes::*;
use super::{word, LinkError, LinkEvent, ACL_DATA_MAX};
use std::collections::VecDeque;

/// First HCI ACL connection handle reserved for BR/EDR links.
pub const BREDR_HANDLE_BASE: u16 = 0x0080;
/// Maximum concurrent Classic Bluetooth ACL links (`0x0080..=0x0083`).
pub const BREDR_HANDLE_MAX: usize = 4;
/// Maximum reassembled BR/EDR L2CAP payload length (exceeds the 672-byte default L2CAP MTU).
const BREDR_L2CAP_MAX: usize = 1024;

/// A Classic Bluetooth (BR/EDR) peer visible to inquiry and remote-name requests.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BredrDevice {
    /// Device address in HCI little-endian byte order.
    pub addr: [u8; 6],
    /// 24-bit Class of Device (e.g. `[0x04, 0x08, 0x00]` for a Toy/Robot).
    pub cod: [u8; 3],
    /// Human-readable device name advertised in EIR and Remote Name Request Complete.
    pub name: String,
    /// Received signal strength in dBm.
    pub rssi: i8,
    /// `true` for Secure Simple Pairing (Just Works); `false` for Legacy PIN pairing (EV3/NXT).
    pub ssp: bool,
    /// Expected PIN for Legacy PIN pairing (empty accepts any non-empty PIN).
    pub pin: Vec<u8>,
}

struct BredrLink {
    handle: u16,
    addr: [u8; 6],
    encrypted: bool,
    ssp: bool,
    fragments: Vec<u8>,
    withheld: u16,
}

/// Controller-side BR/EDR state owned by `super::Controller`.
pub struct BredrController {
    pub simple_pairing_mode: bool,
    pub inquiry_active: bool,
    pub eir_data: [u8; 240],
    pub devices: Vec<BredrDevice>,
    links: Vec<BredrLink>,
    pending_incoming: Option<[u8; 6]>,
    link_keys: Vec<([u8; 6], [u8; 16])>,
}

impl Default for BredrController {
    fn default() -> Self {
        Self {
            simple_pairing_mode: false,
            inquiry_active: false,
            eir_data: [0; 240],
            devices: Vec::new(),
            links: Vec::new(),
            pending_incoming: None,
            link_keys: Vec::new(),
        }
    }
}

/// Whether `handle` falls in the BR/EDR ACL handle range (`0x0080..=0x0083`).
pub fn is_bredr_handle(handle: u16) -> bool {
    (BREDR_HANDLE_BASE..BREDR_HANDLE_BASE + BREDR_HANDLE_MAX as u16).contains(&handle)
}

/// Page-0 LMP feature mask for `READ_LOCAL_FEATURES` and `READ_LOCAL_EXTENDED_FEATURES` page 0.
pub fn local_features(mode: u32) -> [u8; 8] {
    match mode {
        // BR/EDR only: 3/5-slot + encryption + role switch (byte 0),
        // BR/EDR supported (byte 4 bit 5 = 0), EIR + SSP controller support (byte 6),
        // Extended Features present (byte 7 bit 7).
        2 => [0x27, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x80],
        // BTDM (dual mode): BR/EDR + LE Supported (byte 4 bit 6 = 0x40) + SSP + EIR.
        3 => [0x27, 0x00, 0x00, 0x00, 0x40, 0x00, 0x09, 0x80],
        // LE-only default (mode 1): preserves existing ESP32-S3 / C3 / C6 behavior.
        _ => [0x00, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00, 0x80],
    }
}

/// Extended local feature page for `READ_LOCAL_EXTENDED_FEATURES`.
pub fn local_extended_features(mode: u32, page: u8) -> Option<[u8; 8]> {
    match page {
        0 => Some(local_features(mode)),
        1 => Some(match mode {
            // Bit 0: Secure Simple Pairing (Host Support)
            2 => [0x01, 0, 0, 0, 0, 0, 0, 0],
            // Bit 0: SSP (Host Support), Bit 1: LE Supported (Host)
            3 => [0x03, 0, 0, 0, 0, 0, 0, 0],
            // Bit 1: LE Supported (Host)
            _ => [0x02, 0, 0, 0, 0, 0, 0, 0],
        }),
        _ => None,
    }
}

/// Set BR/EDR command support bits in the 65-byte `READ_LOCAL_COMMANDS` response (status + 64 octets).
pub fn apply_local_commands(mode: u32, commands: &mut [u8; 65]) {
    if mode != 2 && mode != 3 {
        return;
    }
    // Bluetooth Core Vol 4 Part E 6.27:
    // Octet 0: Inquiry (0), Inquiry Cancel (1), Create Connection (4), Disconnect (5)
    commands[1 + 0] |= 0x33;
    // Octet 1: Accept/Reject Connection Request (0,1), Link Key Reply/NegReply (2,3), PIN Reply/NegReply (4,5)
    commands[1 + 1] |= 0x3f;
    // Octet 2: Authentication Requested (4), Set Connection Encryption (0? Wait: bit 0 is Change Connection Packet Type;
    // Octet 2 bit 0=Change Conn Packet Type, bit 1=Change Conn Link Key, bit 2=Link Key Selection,
    // bit 3=Remote Name Request, bit 4=Remote Name Request Cancel, bit 5=Read Remote Supported Features,
    // bit 6=Read Remote Extended Features, bit 7=Read Remote Version Information)
    // Octet 1 bit 7=Authentication Requested, Octet 2 bit 0=Set Connection Encryption (Core 5.4 Vol 4 Part E 6.27):
    // Actually in Vol 4 Part E 6.27:
    // Octet 1: bit 6=Change Connection Packet Type, bit 7=Authentication Requested
    // Octet 2: bit 0=Set Connection Encryption, bit 3=Remote Name Request, bit 5=Read Remote Supported Features,
    //          bit 6=Read Remote Extended Features, bit 7=Read Remote Version Information
    commands[1 + 1] |= 0x80;
    commands[1 + 2] |= 0xe9;
    // Octet 3: bit 0=Read Clock Offset
    commands[1 + 3] |= 0x01;
    // Octet 17: bit 5=Write Extended Inquiry Response
    commands[1 + 17] |= 0x20;
    // Octet 18: bit 1=Write Simple Pairing Mode
    commands[1 + 18] |= 0x02;
    // Octet 19: bit 0=IO Capability Request Reply, bit 1=User Confirmation Request Reply,
    //           bit 2=User Confirmation Request Negative Reply, bit 7=IO Capability Request Negative Reply
    commands[1 + 19] |= 0x87;
}

/// Expected parameter length for BR/EDR-specific HCI commands.
pub fn expected_len(op: u16) -> Option<usize> {
    match op {
        INQUIRY_CANCEL => Some(0),
        AUTHENTICATION_REQUESTED | READ_REMOTE_SUPPORTED_FEATURES | READ_CLOCK_OFFSET => Some(2),
        SET_CONNECTION_ENCRYPTION | READ_REMOTE_EXTENDED_FEATURES => Some(3),
        INQUIRY => Some(5),
        LINK_KEY_REQUEST_NEGATIVE_REPLY
        | PIN_CODE_REQUEST_NEGATIVE_REPLY
        | USER_CONFIRMATION_REQUEST_REPLY
        | USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY => Some(6),
        ACCEPT_CONNECTION_REQUEST | REJECT_CONNECTION_REQUEST => Some(7),
        IO_CAPABILITY_REQUEST_REPLY => Some(9),
        REMOTE_NAME_REQUEST => Some(10),
        CREATE_CONNECTION => Some(13),
        LINK_KEY_REQUEST_REPLY => Some(22),
        PIN_CODE_REQUEST_REPLY => Some(23),
        WRITE_EXTENDED_INQUIRY_RESPONSE => Some(241),
        _ => None,
    }
}

fn push_event(out: &mut VecDeque<Vec<u8>>, event: u8, data: &[u8]) {
    let mut p = Vec::with_capacity(3 + data.len());
    p.push(4);
    p.push(event);
    p.push(data.len() as u8);
    p.extend_from_slice(data);
    out.push_back(p);
}

fn push_complete(out: &mut VecDeque<Vec<u8>>, op: u16, response: &[u8]) {
    let mut p = Vec::with_capacity(3 + response.len());
    p.push(1);
    p.push(op as u8);
    p.push((op >> 8) as u8);
    p.extend_from_slice(response);
    push_event(out, 0x0e, &p);
}

fn push_status(out: &mut VecDeque<Vec<u8>>, op: u16, status: u8) {
    push_event(out, 0x0f, &[status, 1, op as u8, (op >> 8) as u8]);
}

fn push_completed_packets(out: &mut VecDeque<Vec<u8>>, handle: u16, count: u16) {
    push_event(
        out,
        0x13,
        &[1, handle as u8, (handle >> 8) as u8, count as u8, (count >> 8) as u8],
    );
}

fn derive_link_key(addr: &[u8; 6], salt: &[u8]) -> [u8; 16] {
    let mut key = [0u8; 16];
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in addr.iter().chain(salt.iter()) {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    key[..8].copy_from_slice(&h.to_le_bytes());
    h ^= 0x9e37_79b9_7f4a_7c15;
    h = h.wrapping_mul(0x0100_0000_01b3);
    key[8..].copy_from_slice(&h.to_le_bytes());
    key
}

fn remote_features_for(ssp: bool) -> [u8; 8] {
    let byte6 = if ssp { 0x09 } else { 0x01 };
    [0x27, 0x00, 0x00, 0x00, 0x00, 0x00, byte6, 0x80]
}

impl BredrController {
    /// Reset volatile HCI state while preserving host-configured nearby BR/EDR devices.
    pub fn reset(&mut self) {
        self.simple_pairing_mode = false;
        self.inquiry_active = false;
        self.eir_data = [0; 240];
        self.links.clear();
        self.pending_incoming = None;
        self.link_keys.clear();
    }

    pub fn add_device(&mut self, device: BredrDevice) {
        if let Some(existing) = self.devices.iter_mut().find(|d| d.addr == device.addr) {
            *existing = device;
        } else if self.devices.len() < 32 {
            self.devices.push(device);
        }
    }

    pub fn clear_devices(&mut self) {
        self.devices.clear();
    }

    pub fn has_link(&self, handle: u16) -> bool {
        self.links.iter().any(|l| l.handle == handle)
    }

    pub fn has_withheld(&self) -> bool {
        self.links.iter().any(|l| l.withheld > 0)
    }

    pub fn flush_withheld(&mut self, out: &mut VecDeque<Vec<u8>>) {
        for link in &mut self.links {
            if link.withheld > 0 {
                let count = std::mem::take(&mut link.withheld);
                push_completed_packets(out, link.handle, count);
            }
        }
    }

    fn alloc_handle(&self) -> Option<u16> {
        (0..BREDR_HANDLE_MAX as u16)
            .map(|i| BREDR_HANDLE_BASE + i)
            .find(|&h| !self.links.iter().any(|l| l.handle == h))
    }

    fn device_by_addr(&self, addr: &[u8; 6]) -> Option<&BredrDevice> {
        self.devices.iter().find(|d| &d.addr == addr)
    }

    fn link_by_handle(&self, handle: u16) -> Option<&BredrLink> {
        self.links.iter().find(|l| l.handle == handle)
    }

    fn link_by_handle_mut(&mut self, handle: u16) -> Option<&mut BredrLink> {
        self.links.iter_mut().find(|l| l.handle == handle)
    }

    fn link_by_addr(&self, addr: &[u8; 6]) -> Option<&BredrLink> {
        self.links.iter().find(|l| &l.addr == addr)
    }

    fn store_link_key(&mut self, addr: [u8; 6], key: [u8; 16]) {
        if let Some((_, existing)) = self.link_keys.iter_mut().find(|(a, _)| *a == addr) {
            *existing = key;
        } else {
            self.link_keys.push((addr, key));
        }
    }

    /// Handle a BR/EDR HCI command when controller mode is 2 (BR/EDR) or 3 (BTDM).
    /// Returns `true` if the opcode was handled here.
    pub fn handle_command(
        &mut self,
        op: u16,
        p: &[u8],
        out: &mut VecDeque<Vec<u8>>,
        events: &mut VecDeque<LinkEvent>,
    ) -> bool {
        match op {
            INQUIRY => {
                let num_responses = p[4] as usize;
                self.inquiry_active = true;
                push_status(out, op, 0x00);
                events.push_back(LinkEvent::BredrInquiryStarted);
                let limit = if num_responses == 0 { self.devices.len() } else { num_responses.min(self.devices.len()) };
                for dev in self.devices.iter().take(limit) {
                    // Extended Inquiry Result (0x2F):
                    // [Num_Responses(1), BD_ADDR(6), Page_Scan_Rep(1), Reserved(1), CoD(3), Clock_Offset(2), RSSI(1), EIR(240)]
                    // Total = 255 bytes.
                    let mut e = Vec::with_capacity(255);
                    e.push(1);
                    e.extend_from_slice(&dev.addr);
                    e.push(0x01); // R1
                    e.push(0x00); // Reserved
                    e.extend_from_slice(&dev.cod);
                    e.extend_from_slice(&[0x00, 0x00]); // Clock Offset
                    e.push(dev.rssi as u8);
                    let mut eir = [0u8; 240];
                    if !dev.name.is_empty() {
                        let name_bytes = dev.name.as_bytes();
                        let n = name_bytes.len().min(238);
                        eir[0] = (n + 1) as u8;
                        eir[1] = 0x09; // Complete Local Name
                        eir[2..2 + n].copy_from_slice(&name_bytes[..n]);
                    }
                    e.extend_from_slice(&eir);
                    push_event(out, 0x2f, &e);
                }
                self.inquiry_active = false;
                push_event(out, 0x01, &[0x00]); // Inquiry Complete
                true
            }
            INQUIRY_CANCEL => {
                self.inquiry_active = false;
                push_complete(out, op, &[0x00]);
                true
            }
            REMOTE_NAME_REQUEST => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                push_status(out, op, 0x00);
                // Remote Name Request Complete (0x07): [Status(1), BD_ADDR(6), Remote_Name(248)] = 255 bytes.
                let mut e = Vec::with_capacity(255);
                e.push(0x00);
                e.extend_from_slice(&addr);
                let mut name = [0u8; 248];
                if let Some(dev) = self.device_by_addr(&addr) {
                    let bytes = dev.name.as_bytes();
                    let n = bytes.len().min(247);
                    name[..n].copy_from_slice(&bytes[..n]);
                }
                e.extend_from_slice(&name);
                push_event(out, 0x07, &e);
                true
            }
            WRITE_EXTENDED_INQUIRY_RESPONSE => {
                self.eir_data.copy_from_slice(&p[1..241]);
                push_complete(out, op, &[0x00]);
                true
            }
            CREATE_CONNECTION => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                if self.link_by_addr(&addr).is_some() {
                    push_status(out, op, 0x0b); // ACL Connection Already Exists
                    return true;
                }
                let Some(handle) = self.alloc_handle() else {
                    push_status(out, op, 0x09); // Connection Limit Exceeded
                    return true;
                };
                let ssp = self.device_by_addr(&addr).map_or(self.simple_pairing_mode, |d| d.ssp);
                push_status(out, op, 0x00);
                self.links.push(BredrLink {
                    handle,
                    addr,
                    encrypted: false,
                    ssp,
                    fragments: Vec::new(),
                    withheld: 0,
                });
                // Connection Complete (0x03): [Status(1), Handle(2), BD_ADDR(6), Link_Type(1=ACL), Encryption(1)]
                let mut e = vec![0x00, handle as u8, (handle >> 8) as u8];
                e.extend_from_slice(&addr);
                e.push(0x01); // ACL
                e.push(0x00); // Encryption disabled
                push_event(out, 0x03, &e);
                events.push_back(LinkEvent::BredrConnected { handle, addr, initiator: true });
                true
            }
            ACCEPT_CONNECTION_REQUEST => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                if self.link_by_addr(&addr).is_some() {
                    push_status(out, op, 0x0b);
                    return true;
                }
                let Some(handle) = self.alloc_handle() else {
                    push_status(out, op, 0x09);
                    return true;
                };
                if self.pending_incoming == Some(addr) {
                    self.pending_incoming = None;
                }
                let ssp = self.device_by_addr(&addr).map_or(self.simple_pairing_mode, |d| d.ssp);
                push_status(out, op, 0x00);
                self.links.push(BredrLink {
                    handle,
                    addr,
                    encrypted: false,
                    ssp,
                    fragments: Vec::new(),
                    withheld: 0,
                });
                let mut e = vec![0x00, handle as u8, (handle >> 8) as u8];
                e.extend_from_slice(&addr);
                e.push(0x01);
                e.push(0x00);
                push_event(out, 0x03, &e);
                events.push_back(LinkEvent::BredrConnected { handle, addr, initiator: false });
                true
            }
            REJECT_CONNECTION_REQUEST => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let reason = p[6];
                if self.pending_incoming == Some(addr) {
                    self.pending_incoming = None;
                }
                push_status(out, op, 0x00);
                let mut e = vec![reason, 0x00, 0x00];
                e.extend_from_slice(&addr);
                e.push(0x01);
                e.push(0x00);
                push_event(out, 0x03, &e);
                true
            }
            READ_REMOTE_SUPPORTED_FEATURES => {
                let handle = word(p);
                let Some(link) = self.link_by_handle(handle) else {
                    push_status(out, op, 0x02);
                    return true;
                };
                let features = remote_features_for(link.ssp);
                push_status(out, op, 0x00);
                let mut e = vec![0x00, handle as u8, (handle >> 8) as u8];
                e.extend_from_slice(&features);
                push_event(out, 0x0b, &e);
                true
            }
            READ_REMOTE_EXTENDED_FEATURES => {
                let handle = word(p);
                let page = p[2];
                let Some(link) = self.link_by_handle(handle) else {
                    push_status(out, op, 0x02);
                    return true;
                };
                let features = match page {
                    0 => remote_features_for(link.ssp),
                    1 => [u8::from(link.ssp), 0, 0, 0, 0, 0, 0, 0],
                    _ => {
                        push_status(out, op, 0x12);
                        return true;
                    }
                };
                push_status(out, op, 0x00);
                let mut e = vec![0x00, handle as u8, (handle >> 8) as u8, page, 1];
                e.extend_from_slice(&features);
                push_event(out, 0x23, &e);
                true
            }
            READ_CLOCK_OFFSET => {
                let handle = word(p);
                if self.link_by_handle(handle).is_none() {
                    push_status(out, op, 0x02);
                    return true;
                }
                push_status(out, op, 0x00);
                push_event(out, 0x1c, &[0x00, handle as u8, (handle >> 8) as u8, 0x00, 0x00]);
                true
            }
            AUTHENTICATION_REQUESTED => {
                let handle = word(p);
                let Some(link) = self.link_by_handle(handle) else {
                    push_status(out, op, 0x02);
                    return true;
                };
                let addr = link.addr;
                push_status(out, op, 0x00);
                // Link Key Request (0x17)
                push_event(out, 0x17, &addr);
                true
            }
            LINK_KEY_REQUEST_REPLY => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let key: [u8; 16] = p[6..22].try_into().unwrap();
                self.store_link_key(addr, key);
                let mut resp = vec![0x00];
                resp.extend_from_slice(&addr);
                push_complete(out, op, &resp);
                if let Some(link) = self.link_by_addr(&addr) {
                    push_event(out, 0x06, &[0x00, link.handle as u8, (link.handle >> 8) as u8]);
                }
                true
            }
            LINK_KEY_REQUEST_NEGATIVE_REPLY => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let mut resp = vec![0x00];
                resp.extend_from_slice(&addr);
                push_complete(out, op, &resp);
                let use_ssp = self
                    .link_by_addr(&addr)
                    .map_or(self.simple_pairing_mode, |l| self.simple_pairing_mode && l.ssp);
                if use_ssp {
                    // IO Capability Request (0x31) -> SSP Just Works flow
                    push_event(out, 0x31, &addr);
                } else {
                    // PIN Code Request (0x16) -> Legacy PIN flow (e.g. EV3/NXT PIN "1234")
                    push_event(out, 0x16, &addr);
                }
                true
            }
            PIN_CODE_REQUEST_REPLY => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let pin_len = (p[6] as usize).min(16);
                let pin = &p[7..7 + pin_len];
                let mut resp = vec![0x00];
                resp.extend_from_slice(&addr);
                push_complete(out, op, &resp);
                let pin_ok = pin_len > 0
                    && self
                        .device_by_addr(&addr)
                        .is_none_or(|d| d.pin.is_empty() || d.pin.as_slice() == pin);
                let handle = self.link_by_addr(&addr).map(|l| l.handle);
                if pin_ok {
                    let key = derive_link_key(&addr, pin);
                    self.store_link_key(addr, key);
                    // Link Key Notification (0x18): [BD_ADDR(6), Link_Key(16), Key_Type(1=0x00 Combination)]
                    let mut n = Vec::with_capacity(23);
                    n.extend_from_slice(&addr);
                    n.extend_from_slice(&key);
                    n.push(0x00);
                    push_event(out, 0x18, &n);
                    if let Some(h) = handle {
                        push_event(out, 0x06, &[0x00, h as u8, (h >> 8) as u8]);
                    }
                } else if let Some(h) = handle {
                    // Authentication Failure (0x05)
                    push_event(out, 0x06, &[0x05, h as u8, (h >> 8) as u8]);
                }
                true
            }
            PIN_CODE_REQUEST_NEGATIVE_REPLY => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let mut resp = vec![0x00];
                resp.extend_from_slice(&addr);
                push_complete(out, op, &resp);
                if let Some(link) = self.link_by_addr(&addr) {
                    push_event(out, 0x06, &[0x06, link.handle as u8, (link.handle >> 8) as u8]);
                }
                true
            }
            IO_CAPABILITY_REQUEST_REPLY => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let mut resp = vec![0x00];
                resp.extend_from_slice(&addr);
                push_complete(out, op, &resp);
                // IO Capability Response (0x32): NoInputNoOutput (0x03), No OOB (0x00), No MITM (0x00)
                let mut io_rsp = Vec::with_capacity(9);
                io_rsp.extend_from_slice(&addr);
                io_rsp.extend_from_slice(&[0x03, 0x00, 0x00]);
                push_event(out, 0x32, &io_rsp);
                // User Confirmation Request (0x33): [BD_ADDR(6), Numeric_Value(4)]
                let mut uc = Vec::with_capacity(10);
                uc.extend_from_slice(&addr);
                uc.extend_from_slice(&0u32.to_le_bytes());
                push_event(out, 0x33, &uc);
                true
            }
            USER_CONFIRMATION_REQUEST_REPLY => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let mut resp = vec![0x00];
                resp.extend_from_slice(&addr);
                push_complete(out, op, &resp);
                // Simple Pairing Complete (0x36): [Status(1), BD_ADDR(6)]
                let mut spc = vec![0x00];
                spc.extend_from_slice(&addr);
                push_event(out, 0x36, &spc);
                let key = derive_link_key(&addr, b"ssp-just-works");
                self.store_link_key(addr, key);
                // Link Key Notification (0x18): Key_Type 0x04 = Unauthenticated Combination Key (P-192)
                let mut n = Vec::with_capacity(23);
                n.extend_from_slice(&addr);
                n.extend_from_slice(&key);
                n.push(0x04);
                push_event(out, 0x18, &n);
                if let Some(link) = self.link_by_addr(&addr) {
                    push_event(out, 0x06, &[0x00, link.handle as u8, (link.handle >> 8) as u8]);
                }
                true
            }
            USER_CONFIRMATION_REQUEST_NEGATIVE_REPLY => {
                let addr: [u8; 6] = p[0..6].try_into().unwrap();
                let mut resp = vec![0x00];
                resp.extend_from_slice(&addr);
                push_complete(out, op, &resp);
                let mut spc = vec![0x05];
                spc.extend_from_slice(&addr);
                push_event(out, 0x36, &spc);
                if let Some(link) = self.link_by_addr(&addr) {
                    push_event(out, 0x06, &[0x05, link.handle as u8, (link.handle >> 8) as u8]);
                }
                true
            }
            SET_CONNECTION_ENCRYPTION => {
                let handle = word(p);
                let enable = p[2];
                let Some(link) = self.link_by_handle_mut(handle) else {
                    push_status(out, op, 0x02);
                    return true;
                };
                link.encrypted = enable != 0;
                push_status(out, op, 0x00);
                // Encryption Change (0x08): [Status(1), Handle(2), Encryption_Enabled(1)]
                push_event(out, 0x08, &[0x00, handle as u8, (handle >> 8) as u8, enable]);
                true
            }
            _ => false,
        }
    }

    /// Disconnect a BR/EDR handle initiated by the guest (`DISCONNECT`) or remote peer.
    pub fn disconnect(
        &mut self,
        handle: u16,
        reason: u8,
        emit_status: bool,
        out: &mut VecDeque<Vec<u8>>,
        events: &mut VecDeque<LinkEvent>,
    ) -> bool {
        let Some(pos) = self.links.iter().position(|l| l.handle == handle) else {
            return false;
        };
        if emit_status {
            push_status(out, DISCONNECT, 0x00);
        }
        self.links.remove(pos);
        push_event(out, 0x05, &[0x00, handle as u8, (handle >> 8) as u8, reason]);
        events.push_back(LinkEvent::BredrDisconnected { handle, reason });
        true
    }

    /// Notify the guest of an incoming Classic BT connection request from a remote peer.
    pub fn incoming_connection(&mut self, addr: [u8; 6], cod: [u8; 3], out: &mut VecDeque<Vec<u8>>) {
        self.pending_incoming = Some(addr);
        // Connection Request (0x04): [BD_ADDR(6), Class_of_Device(3), Link_Type(1=ACL)]
        let mut e = Vec::with_capacity(10);
        e.extend_from_slice(&addr);
        e.extend_from_slice(&cod);
        e.push(0x01);
        push_event(out, 0x04, &e);
    }

    /// Reassemble guest -> peer BR/EDR ACL data on `handle` (`0x0080..=0x0083`).
    pub fn handle_acl(
        &mut self,
        handle: u16,
        boundary: u16,
        payload: &[u8],
        peer_busy: bool,
        out: &mut VecDeque<Vec<u8>>,
        events: &mut VecDeque<LinkEvent>,
    ) -> bool {
        let Some(link) = self.link_by_handle_mut(handle) else {
            return false;
        };
        if boundary == 0 || boundary == 2 {
            link.fragments.clear();
        } else if boundary != 1 || link.fragments.is_empty() {
            events.push_back(LinkEvent::Invalid(LinkError::AclContinuation));
            return true;
        }
        link.fragments.extend_from_slice(payload);
        if peer_busy {
            link.withheld = link.withheld.saturating_add(1);
        } else {
            push_completed_packets(out, handle, 1);
        }
        if link.fragments.len() < 4 {
            return true;
        }
        let len = word(&link.fragments) as usize;
        if len > BREDR_L2CAP_MAX || link.fragments.len() > len + 4 {
            link.fragments.clear();
            events.push_back(LinkEvent::Invalid(LinkError::L2capLength));
            return true;
        }
        if link.fragments.len() < len + 4 {
            return true;
        }
        let data = std::mem::take(&mut link.fragments);
        let cid = word(&data[2..]);
        events.push_back(LinkEvent::BredrAcl {
            handle,
            cid,
            pdu: data[4..].to_vec(),
        });
        true
    }

    /// Fragment and enqueue a peer -> guest BR/EDR L2CAP PDU on `handle` (`0x0080..=0x0083`).
    pub fn send_acl(
        &self,
        handle: u16,
        cid: u16,
        pdu: &[u8],
        out: &mut VecDeque<Vec<u8>>,
        guest_unread: &mut usize,
    ) -> bool {
        if !self.has_link(handle) {
            return false;
        }
        let mut data = Vec::with_capacity(pdu.len() + 4);
        data.extend_from_slice(&(pdu.len() as u16).to_le_bytes());
        data.extend_from_slice(&cid.to_le_bytes());
        data.extend_from_slice(pdu);
        for (i, part) in data.chunks(ACL_DATA_MAX).enumerate() {
            let flags = if i == 0 { 0x20 } else { 0x10 };
            let mut p = vec![2, handle as u8, ((handle >> 8) as u8 & 0x0f) | flags];
            p.extend_from_slice(&(part.len() as u16).to_le_bytes());
            p.extend_from_slice(part);
            out.push_back(p);
            *guest_unread += 1;
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::bridge::{
        RX_BREDR_ACL, RX_BREDR_CONNECT_REQUEST, RX_BREDR_DEVICE_ADD, TX_BREDR_ACL,
        TX_BREDR_CONNECTED, TX_BREDR_DISCONNECTED, TX_BREDR_INQUIRY_START,
    };
    use crate::ble::peer::Session;

    fn hci_cmd(s: &mut Session, op: u16, p: &[u8]) {
        let mut pkt = vec![1, op as u8, (op >> 8) as u8, p.len() as u8];
        pkt.extend_from_slice(p);
        s.send(&pkt);
    }

    fn drain_events(s: &mut Session) -> Vec<Vec<u8>> {
        std::iter::from_fn(|| s.pop_packet()).collect()
    }

    #[test]
    fn mode_2_and_3_advertise_bredr_and_ssp_features_and_commands() {
        for (mode, expect_le, expect_ssp) in [(1, true, false), (2, false, true), (3, true, true)] {
            let mut s = Session::default();
            s.set_mode(mode);

            hci_cmd(&mut s, READ_LOCAL_FEATURES, &[]);
            let f = s.pop_packet().unwrap();
            assert_eq!(f[1], 0x0e);
            let feats = &f[7..15];
            assert_eq!(feats[4] & 0x40 != 0, expect_le, "mode {mode} LE bit");
            assert_eq!(feats[6] & 0x08 != 0, expect_ssp, "mode {mode} SSP controller bit");

            hci_cmd(&mut s, READ_LOCAL_EXTENDED_FEATURES, &[1]);
            let ef = s.pop_packet().unwrap();
            let host_feats = &ef[9..17];
            assert_eq!(host_feats[0] & 0x01 != 0, expect_ssp, "mode {mode} SSP host bit");
            assert_eq!(host_feats[0] & 0x02 != 0, expect_le, "mode {mode} LE host bit");

            hci_cmd(&mut s, READ_LOCAL_COMMANDS, &[]);
            let cmds = s.pop_packet().unwrap();
            assert_eq!(cmds[7] & 0x01 != 0, expect_ssp, "mode {mode} Inquiry command bit");
            assert_eq!(cmds[7 + 19] & 0x03 == 0x03, expect_ssp, "mode {mode} SSP reply bits");
        }
    }

    #[test]
    fn bredr_inquiry_connect_legacy_pin_1234_and_rfcomm_acl_roundtrip() {
        let mut s = Session::default();
        s.set_mode(3);
        s.set_bt_bridge(true);

        // Register a simulated LEGO EV3 brick requiring Legacy PIN "1234"
        let ev3_addr = [0x01, 0x02, 0x03, 0x53, 0x16, 0x00];
        let mut dev_frame = vec![RX_BREDR_DEVICE_ADD];
        dev_frame.extend_from_slice(&ev3_addr);
        dev_frame.extend_from_slice(&[0x04, 0x08, 0x00]); // CoD: Toy/Robot
        dev_frame.push((-42i8) as u8);
        dev_frame.push(0); // Legacy PIN (ssp = false)
        dev_frame.push(4);
        dev_frame.extend_from_slice(b"1234");
        dev_frame.push(3);
        dev_frame.extend_from_slice(b"EV3");
        s.inject_bt_frame(&dev_frame).unwrap();

        // 1. Inquiry -> Command Status + Extended Inquiry Result (0x2F) + Inquiry Complete (0x01)
        hci_cmd(&mut s, INQUIRY, &[0x33, 0x8b, 0x9e, 4, 0]);
        let evs = drain_events(&mut s);
        assert_eq!(evs.len(), 3);
        assert_eq!(evs[0][1], 0x0f); // Command Status
        assert_eq!(evs[1][1], 0x2f); // Extended Inquiry Result
        assert_eq!(&evs[1][4..10], &ev3_addr);
        assert_eq!(&evs[1][18..23], &[4, 0x09, b'E', b'V', b'3']);
        assert_eq!(evs[2][1], 0x01); // Inquiry Complete
        let bridge_frames = s.take_bt_frames();
        assert_eq!(bridge_frames, vec![vec![TX_BREDR_INQUIRY_START]]);

        // Remote Name Request -> 0x07
        let mut rnr = [0u8; 10];
        rnr[..6].copy_from_slice(&ev3_addr);
        hci_cmd(&mut s, REMOTE_NAME_REQUEST, &rnr);
        let evs = drain_events(&mut s);
        assert_eq!(evs[1][1], 0x07);
        assert_eq!(&evs[1][10..13], b"EV3");

        // Write EIR & Inquiry Cancel
        hci_cmd(&mut s, WRITE_EXTENDED_INQUIRY_RESPONSE, &[0; 241]);
        hci_cmd(&mut s, INQUIRY_CANCEL, &[]);
        let evs = drain_events(&mut s);
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0][6], 0);
        assert_eq!(evs[1][6], 0);

        // 2. Create Connection -> handle 0x0080, link_type = 0x01 (ACL)
        let mut cc = [0u8; 13];
        cc[..6].copy_from_slice(&ev3_addr);
        hci_cmd(&mut s, CREATE_CONNECTION, &cc);
        let evs = drain_events(&mut s);
        assert_eq!(evs[0][1], 0x0f);
        assert_eq!(evs[1][1], 0x03); // Connection Complete
        let handle = u16::from_le_bytes([evs[1][4], evs[1][5]]);
        assert_eq!(handle, BREDR_HANDLE_BASE);
        assert_eq!(evs[1][12], 0x01); // ACL link_type
        let bf = s.take_bt_frames();
        assert_eq!(bf[0][0], TX_BREDR_CONNECTED);
        assert_eq!(u16::from_le_bytes([bf[0][1], bf[0][2]]), BREDR_HANDLE_BASE);

        // Remote features & clock offset
        hci_cmd(&mut s, READ_REMOTE_SUPPORTED_FEATURES, &handle.to_le_bytes());
        hci_cmd(&mut s, READ_REMOTE_EXTENDED_FEATURES, &[handle as u8, (handle >> 8) as u8, 1]);
        hci_cmd(&mut s, READ_CLOCK_OFFSET, &handle.to_le_bytes());
        let evs = drain_events(&mut s);
        assert!(evs.iter().any(|e| e[1] == 0x0b && e[3] == 0));
        assert!(evs.iter().any(|e| e[1] == 0x23 && e[3] == 0 && e[6] == 1));
        assert!(evs.iter().any(|e| e[1] == 0x1c && e[3] == 0));

        // 3. Legacy PIN "1234" pairing -> Authentication Complete + Encryption Change (0x08)
        hci_cmd(&mut s, AUTHENTICATION_REQUESTED, &handle.to_le_bytes());
        let evs = drain_events(&mut s);
        assert_eq!(evs[1][1], 0x17); // Link Key Request

        hci_cmd(&mut s, LINK_KEY_REQUEST_NEGATIVE_REPLY, &ev3_addr);
        let evs = drain_events(&mut s);
        assert_eq!(evs[1][1], 0x16); // PIN Code Request

        let mut pin_reply = [0u8; 23];
        pin_reply[..6].copy_from_slice(&ev3_addr);
        pin_reply[6] = 4;
        pin_reply[7..11].copy_from_slice(b"1234");
        hci_cmd(&mut s, PIN_CODE_REQUEST_REPLY, &pin_reply);
        let evs = drain_events(&mut s);
        assert!(evs.iter().any(|e| e[1] == 0x18)); // Link Key Notification
        assert!(evs.iter().any(|e| e[1] == 0x06 && e[3] == 0)); // Authentication Complete OK

        hci_cmd(&mut s, SET_CONNECTION_ENCRYPTION, &[handle as u8, (handle >> 8) as u8, 1]);
        let evs = drain_events(&mut s);
        assert!(evs.iter().any(|e| e[1] == 0x08 && e[3] == 0 && e[6] == 1)); // Encryption Change

        // 4. BredrAcl roundtrip (simulated EV3 RFCOMM L2CAP CID 0x0040)
        let rfcomm_tx = b"\x09\x00\x01\x00\x80\x00\x00\x94\x01\x81\x02"; // EV3 direct command
        let l2cap_len = rfcomm_tx.len() as u16;
        let acl_len = (rfcomm_tx.len() + 4) as u16;
        let mut h4_acl = vec![
            2,
            handle as u8,
            ((handle >> 8) as u8) | 0x20,
            acl_len as u8,
            (acl_len >> 8) as u8,
            l2cap_len as u8,
            (l2cap_len >> 8) as u8,
            0x40,
            0x00,
        ];
        h4_acl.extend_from_slice(rfcomm_tx);
        s.send(&h4_acl);
        let credits = drain_events(&mut s);
        assert_eq!(credits[0][1], 0x13); // Number Of Completed Packets
        let bf = s.take_bt_frames();
        assert_eq!(bf.len(), 1);
        assert_eq!(bf[0][0], TX_BREDR_ACL);
        assert_eq!(u16::from_le_bytes([bf[0][1], bf[0][2]]), handle);
        assert_eq!(u16::from_le_bytes([bf[0][3], bf[0][4]]), 0x0040);
        assert_eq!(&bf[0][5..], rfcomm_tx);

        // Host -> Guest BR/EDR ACL reply
        let rfcomm_rx = b"\x03\x00\x01\x00\x02";
        let mut rx_frame = vec![RX_BREDR_ACL];
        rx_frame.extend_from_slice(&handle.to_le_bytes());
        rx_frame.extend_from_slice(&0x0040u16.to_le_bytes());
        rx_frame.extend_from_slice(rfcomm_rx);
        s.inject_bt_frame(&rx_frame).unwrap();
        let rx_pkts = drain_events(&mut s);
        assert_eq!(rx_pkts.len(), 1);
        assert_eq!(rx_pkts[0][0], 2);
        assert_eq!(u16::from_le_bytes([rx_pkts[0][1], rx_pkts[0][2]]) & 0x0fff, handle);
        assert_eq!(&rx_pkts[0][9..], rfcomm_rx);

        // 5. Disconnect
        hci_cmd(&mut s, DISCONNECT, &[handle as u8, (handle >> 8) as u8, 0x13]);
        let evs = drain_events(&mut s);
        assert!(evs.iter().any(|e| e[1] == 0x05 && e[3] == 0));
        let bf = s.take_bt_frames();
        assert_eq!(bf[0][0], TX_BREDR_DISCONNECTED);
    }

    #[test]
    fn bredr_ssp_just_works_and_incoming_accept_reject() {
        let mut s = Session::default();
        s.set_mode(2);
        s.set_bt_bridge(true);

        // Enable SSP mode on controller
        hci_cmd(&mut s, WRITE_SIMPLE_PAIRING_MODE, &[1]);
        drain_events(&mut s);

        // Incoming connection request from peer -> Reject first
        let peer_a = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
        let mut req = vec![RX_BREDR_CONNECT_REQUEST];
        req.extend_from_slice(&peer_a);
        req.extend_from_slice(&[0x04, 0x08, 0x00]);
        s.inject_bt_frame(&req).unwrap();
        let evs = drain_events(&mut s);
        assert_eq!(evs[0][1], 0x04); // Connection Request

        let mut rej = [0u8; 7];
        rej[..6].copy_from_slice(&peer_a);
        rej[6] = 0x0d; // Limited Resources
        hci_cmd(&mut s, REJECT_CONNECTION_REQUEST, &rej);
        let evs = drain_events(&mut s);
        assert_eq!(evs[1][1], 0x03);
        assert_eq!(evs[1][3], 0x0d);

        // Incoming connection request again -> Accept
        s.inject_bt_frame(&req).unwrap();
        drain_events(&mut s);
        let mut acc = [0u8; 7];
        acc[..6].copy_from_slice(&peer_a);
        acc[6] = 0x01; // Remain peripheral
        hci_cmd(&mut s, ACCEPT_CONNECTION_REQUEST, &acc);
        let evs = drain_events(&mut s);
        assert_eq!(evs[1][1], 0x03);
        assert_eq!(evs[1][3], 0x00);

        // SSP Just Works pairing sequence
        hci_cmd(&mut s, LINK_KEY_REQUEST_NEGATIVE_REPLY, &peer_a);
        let evs = drain_events(&mut s);
        assert_eq!(evs[1][1], 0x31); // IO Capability Request

        let mut io_rep = [0u8; 9];
        io_rep[..6].copy_from_slice(&peer_a);
        io_rep[6] = 0x03; // NoInputNoOutput
        hci_cmd(&mut s, IO_CAPABILITY_REQUEST_REPLY, &io_rep);
        let evs = drain_events(&mut s);
        assert!(evs.iter().any(|e| e[1] == 0x32)); // IO Capability Response
        assert!(evs.iter().any(|e| e[1] == 0x33)); // User Confirmation Request

        hci_cmd(&mut s, USER_CONFIRMATION_REQUEST_REPLY, &peer_a);
        let evs = drain_events(&mut s);
        assert!(evs.iter().any(|e| e[1] == 0x36 && e[3] == 0)); // Simple Pairing Complete
        assert!(evs.iter().any(|e| e[1] == 0x18)); // Link Key Notification
        assert!(evs.iter().any(|e| e[1] == 0x06 && e[3] == 0)); // Authentication Complete
    }
}
