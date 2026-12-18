//! Binary link bridge framing for external Bluetooth hosts (e.g. Brickwright `air.js`).
//!
//! Mirrors the `ethernet_relay` pattern: when enabled on a `Session`, `LinkEvent`s from the
//! virtual controller are encoded into bounded binary frames instead of being consumed by the
//! built-in virtual `Peer`, and host-injected binary frames are decoded into `LinkAction`s.
use super::bredr::BredrDevice;
use super::{word, LinkAction, LinkEvent};
use std::collections::VecDeque;

/// Maximum outbound frames buffered before oldest frames are dropped.
pub const BRIDGE_QUEUE_MAX: usize = 256;

// Outbound frame tags (controller -> host `air.js`).
pub const TX_BLE_ADV: u8 = 0x01;
pub const TX_BLE_ADV_STOP: u8 = 0x02;
pub const TX_BLE_SCAN_START: u8 = 0x03;
pub const TX_BLE_SCAN_STOP: u8 = 0x04;
pub const TX_BLE_CONNECTED: u8 = 0x05;
pub const TX_BLE_DISCONNECTED: u8 = 0x06;
pub const TX_BLE_DATA: u8 = 0x07;
pub const TX_BREDR_INQUIRY_START: u8 = 0x10;
pub const TX_BREDR_CONNECTED: u8 = 0x11;
pub const TX_BREDR_DISCONNECTED: u8 = 0x12;
pub const TX_BREDR_ACL: u8 = 0x13;
pub const TX_RESET: u8 = 0x7f;

// Inbound frame tags (host `air.js` -> controller).
pub const RX_BLE_REPORT: u8 = 0x01;
pub const RX_BLE_CONNECT: u8 = 0x02;
pub const RX_BLE_DISCONNECT: u8 = 0x03;
pub const RX_BLE_DATA: u8 = 0x04;
pub const RX_BREDR_DEVICE_ADD: u8 = 0x10;
pub const RX_BREDR_DEVICES_CLEAR: u8 = 0x11;
pub const RX_BREDR_CONNECT_REQUEST: u8 = 0x12;
pub const RX_BREDR_DISCONNECT: u8 = 0x13;
pub const RX_BREDR_ACL: u8 = 0x14;

/// Bounded outbound frame queue for raw BT link bridging.
#[derive(Default)]
pub struct BtBridge {
    pub enabled: bool,
    out: VecDeque<Vec<u8>>,
}

impl BtBridge {
    pub fn set_enabled(&mut self, enabled: bool) {
        self.enabled = enabled;
        self.out.clear();
    }

    pub fn push_event(&mut self, event: &LinkEvent) {
        if !self.enabled {
            return;
        }
        let Some(frame) = encode_event(event) else {
            return;
        };
        if self.out.len() >= BRIDGE_QUEUE_MAX {
            self.out.pop_front();
        }
        self.out.push_back(frame);
    }

    pub fn take_frames(&mut self) -> Vec<Vec<u8>> {
        self.out.drain(..).collect()
    }
}

/// Encode a controller `LinkEvent` into a compact binary frame for `air.js`.
pub fn encode_event(event: &LinkEvent) -> Option<Vec<u8>> {
    match event {
        LinkEvent::Advertising(adv, rsp) => {
            let adv_len = adv.len().min(31);
            let rsp_len = rsp.len().min(31);
            let mut f = Vec::with_capacity(3 + adv_len + rsp_len);
            f.push(TX_BLE_ADV);
            f.push(adv_len as u8);
            f.extend_from_slice(&adv[..adv_len]);
            f.push(rsp_len as u8);
            f.extend_from_slice(&rsp[..rsp_len]);
            Some(f)
        }
        LinkEvent::AdvertisingStopped => Some(vec![TX_BLE_ADV_STOP]),
        LinkEvent::Scan(active) => Some(vec![TX_BLE_SCAN_START, u8::from(*active)]),
        LinkEvent::ScanStopped => Some(vec![TX_BLE_SCAN_STOP]),
        LinkEvent::LeConnected { handle, addr, addr_type, guest_central } => {
            let mut f = Vec::with_capacity(11);
            f.push(TX_BLE_CONNECTED);
            f.extend_from_slice(&handle.to_le_bytes());
            f.push(*addr_type);
            f.extend_from_slice(addr);
            f.push(u8::from(*guest_central));
            Some(f)
        }
        LinkEvent::LeDisconnected { handle, reason } => {
            let mut f = Vec::with_capacity(4);
            f.push(TX_BLE_DISCONNECTED);
            f.extend_from_slice(&handle.to_le_bytes());
            f.push(*reason);
            Some(f)
        }
        LinkEvent::LeData { handle, cid, pdu } => {
            let mut f = Vec::with_capacity(5 + pdu.len());
            f.push(TX_BLE_DATA);
            f.extend_from_slice(&handle.to_le_bytes());
            f.extend_from_slice(&cid.to_le_bytes());
            f.extend_from_slice(pdu);
            Some(f)
        }
        LinkEvent::BredrInquiryStarted => Some(vec![TX_BREDR_INQUIRY_START]),
        LinkEvent::BredrConnected { handle, addr, initiator } => {
            let mut f = Vec::with_capacity(10);
            f.push(TX_BREDR_CONNECTED);
            f.extend_from_slice(&handle.to_le_bytes());
            f.extend_from_slice(addr);
            f.push(u8::from(*initiator));
            Some(f)
        }
        LinkEvent::BredrDisconnected { handle, reason } => {
            let mut f = Vec::with_capacity(4);
            f.push(TX_BREDR_DISCONNECTED);
            f.extend_from_slice(&handle.to_le_bytes());
            f.push(*reason);
            Some(f)
        }
        LinkEvent::BredrAcl { handle, cid, pdu } => {
            let mut f = Vec::with_capacity(5 + pdu.len());
            f.push(TX_BREDR_ACL);
            f.extend_from_slice(&handle.to_le_bytes());
            f.extend_from_slice(&cid.to_le_bytes());
            f.extend_from_slice(pdu);
            Some(f)
        }
        LinkEvent::Reset => Some(vec![TX_RESET]),
        // Legacy single-peer events are already represented by LeConnected/LeDisconnected/LeData.
        LinkEvent::Connected(_)
        | LinkEvent::Disconnected
        | LinkEvent::Data(_, _)
        | LinkEvent::Invalid(_)
        | LinkEvent::Unsupported(_) => None,
    }
}

/// Decode a host-injected binary frame from `air.js` into a `LinkAction`.
pub fn decode_action(frame: &[u8]) -> Result<LinkAction, String> {
    let Some(&tag) = frame.first() else {
        return Err("empty BT bridge frame".into());
    };
    let p = &frame[1..];
    match tag {
        RX_BLE_REPORT => {
            // [event_type(1), addr_type(1), addr(6), rssi(1), active(1), adv_len(1), adv(..), rsp_len(1), rsp(..)]
            if p.len() < 12 {
                return Err("truncated BLE report frame".into());
            }
            let event_type = p[0];
            let addr_type = p[1];
            let addr: [u8; 6] = p[2..8].try_into().unwrap();
            let rssi = p[8] as i8;
            let active = p[9] != 0;
            let adv_len = p[10] as usize;
            if adv_len > 31 || p.len() < 12 + adv_len {
                return Err("invalid BLE report adv_len".into());
            }
            let data = p[11..11 + adv_len].to_vec();
            let rsp_len = p[11 + adv_len] as usize;
            if rsp_len > 31 || p.len() != 12 + adv_len + rsp_len {
                return Err("invalid BLE report rsp_len".into());
            }
            let scan_response = p[12 + adv_len..].to_vec();
            if event_type == 0x00 {
                Ok(LinkAction::ReportConnectable {
                    addr,
                    addr_type,
                    data,
                    scan_response,
                    rssi,
                    active,
                })
            } else {
                Ok(LinkAction::Report {
                    addr,
                    addr_type,
                    data,
                    scan_response,
                    rssi,
                    active,
                })
            }
        }
        RX_BLE_CONNECT => {
            if p.len() != 7 {
                return Err("BLE connect frame must be 8 bytes".into());
            }
            Ok(LinkAction::LeConnect {
                addr_type: p[0],
                addr: p[1..7].try_into().unwrap(),
            })
        }
        RX_BLE_DISCONNECT => {
            if p.len() != 3 {
                return Err("BLE disconnect frame must be 4 bytes".into());
            }
            Ok(LinkAction::LeDisconnect {
                handle: word(p),
                reason: p[2],
            })
        }
        RX_BLE_DATA => {
            if p.len() < 4 {
                return Err("truncated BLE data frame".into());
            }
            Ok(LinkAction::LeData {
                handle: word(p),
                cid: word(&p[2..]),
                pdu: p[4..].to_vec(),
            })
        }
        RX_BREDR_DEVICE_ADD => {
            // [addr(6), cod(3), rssi(1), ssp(1), pin_len(1), pin(..), name_len(1), name(..)]
            if p.len() < 13 {
                return Err("truncated BR/EDR device frame".into());
            }
            let addr: [u8; 6] = p[0..6].try_into().unwrap();
            let cod: [u8; 3] = p[6..9].try_into().unwrap();
            let rssi = p[9] as i8;
            let ssp = p[10] != 0;
            let pin_len = p[11] as usize;
            if pin_len > 16 || p.len() < 13 + pin_len {
                return Err("invalid BR/EDR device pin_len".into());
            }
            let pin = p[12..12 + pin_len].to_vec();
            let name_len = p[12 + pin_len] as usize;
            if p.len() != 13 + pin_len + name_len {
                return Err("invalid BR/EDR device name_len".into());
            }
            let name = String::from_utf8_lossy(&p[13 + pin_len..]).into_owned();
            Ok(LinkAction::BredrDeviceAdd(BredrDevice {
                addr,
                cod,
                name,
                rssi,
                ssp,
                pin,
            }))
        }
        RX_BREDR_DEVICES_CLEAR => {
            if !p.is_empty() {
                return Err("BR/EDR clear devices frame takes no payload".into());
            }
            Ok(LinkAction::BredrDevicesClear)
        }
        RX_BREDR_CONNECT_REQUEST => {
            if p.len() != 9 {
                return Err("BR/EDR connect request frame must be 10 bytes".into());
            }
            Ok(LinkAction::BredrConnectRequest {
                addr: p[0..6].try_into().unwrap(),
                cod: p[6..9].try_into().unwrap(),
            })
        }
        RX_BREDR_DISCONNECT => {
            if p.len() != 3 {
                return Err("BR/EDR disconnect frame must be 4 bytes".into());
            }
            Ok(LinkAction::BredrDisconnect {
                handle: word(p),
                reason: p[2],
            })
        }
        RX_BREDR_ACL => {
            if p.len() < 4 {
                return Err("truncated BR/EDR ACL frame".into());
            }
            Ok(LinkAction::BredrAcl {
                handle: word(p),
                cid: word(&p[2..]),
                pdu: p[4..].to_vec(),
            })
        }
        _ => Err(format!("unknown BT bridge frame tag 0x{tag:02x}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ble::opcodes::*;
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
    fn multi_peer_ble_mould_king_fff0_adv_and_nus_att_roundtrip() {
        let mut s = Session::default();
        s.set_bt_bridge(true);

        // 1. Raw 31-byte LE_SET_ADVERTISING_DATA carrying Mould King 4.0/6.0 0xFFF0 Manufacturer Data
        let mut mk_adv = [0u8; 32];
        let payload = [
            0x02, 0x01, 0x06, // Flags
            0x1b, 0xff, 0xf0, 0xff, // Manufacturer Specific Data, company ID 0xFFF0
            0x6d, 0xb6, 0x43, 0xce, 0x97, 0xfe, 0x42, 0x7c,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        assert_eq!(payload.len(), 31);
        mk_adv[0] = 31;
        mk_adv[1..32].copy_from_slice(&payload);
        hci_cmd(&mut s, LE_SET_ADVERTISING_DATA, &mk_adv);
        hci_cmd(&mut s, LE_SET_ADVERTISING_ENABLE, &[1]);
        drain_events(&mut s);

        let frames = s.take_bt_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0][0], TX_BLE_ADV);
        assert_eq!(frames[0][1], 31);
        assert_eq!(&frames[0][2..33], &payload);

        // 2. Inject connectable ADV_IND (0x00) report for a nearby Brickwright NUS peripheral
        let peer1 = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let peer2 = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
        let nus_adv = b"\x02\x01\x06\x07\x09BW-NUS";
        let mut rep = vec![RX_BLE_REPORT, 0x00, 0x00]; // event_type=0x00 (ADV_IND), addr_type=public
        rep.extend_from_slice(&peer1);
        rep.push((-55i8) as u8);
        rep.push(0); // passive
        rep.push(nus_adv.len() as u8);
        rep.extend_from_slice(nus_adv);
        rep.push(0); // no scan rsp
        s.inject_bt_frame(&rep).unwrap();
        let evs = drain_events(&mut s);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0][1], 0x3e); // LE Meta
        assert_eq!(evs[0][3], 0x02); // LE Advertising Report
        assert_eq!(evs[0][5], 0x00); // ADV_IND (connectable)
        assert_eq!(&evs[0][7..13], &peer1);

        // 3. Connect to 2 distinct peers concurrently (handles 0x0001 and 0x0002)
        for (idx, peer) in [peer1, peer2].iter().enumerate() {
            let mut cc = [0u8; 25];
            cc[5] = 0; // public
            cc[6..12].copy_from_slice(peer);
            hci_cmd(&mut s, LE_CREATE_CONNECTION, &cc);
            let evs = drain_events(&mut s);
            assert_eq!(evs[0][1], 0x0f);
            assert_eq!(evs[0][3], 0x00);
            assert_eq!(evs[1][1], 0x3e);
            assert_eq!(evs[1][3], 0x01); // LE Connection Complete
            assert_eq!(u16::from_le_bytes([evs[1][5], evs[1][6]]), (idx + 1) as u16);
            assert_eq!(&evs[1][9..15], peer);
        }
        let bf = s.take_bt_frames();
        assert_eq!(bf.len(), 2);
        assert_eq!((bf[0][0], u16::from_le_bytes([bf[0][1], bf[0][2]])), (TX_BLE_CONNECTED, 1));
        assert_eq!((bf[1][0], u16::from_le_bytes([bf[1][1], bf[1][2]])), (TX_BLE_CONNECTED, 2));

        // 4. NUS ATT/L2CAP roundtrip on handle 2 (CID 0x0004)
        let nus_write = b"\x52\x0c\x00hello-nus"; // ATT Write Command to NUS RX char handle 0x000c
        let l2cap_len = nus_write.len() as u16;
        let acl_len = (nus_write.len() + 4) as u16;
        let mut h4 = vec![2, 2, 0x20, acl_len as u8, (acl_len >> 8) as u8, l2cap_len as u8, (l2cap_len >> 8) as u8, 4, 0];
        h4.extend_from_slice(nus_write);
        s.send(&h4);
        drain_events(&mut s);
        let bf = s.take_bt_frames();
        assert_eq!(bf.len(), 1);
        assert_eq!(bf[0][0], TX_BLE_DATA);
        assert_eq!(u16::from_le_bytes([bf[0][1], bf[0][2]]), 2);
        assert_eq!(u16::from_le_bytes([bf[0][3], bf[0][4]]), 4);
        assert_eq!(&bf[0][5..], nus_write);

        // Host -> Guest NUS notification on handle 2
        let nus_notify = b"\x1b\x0e\x00pong";
        let mut rx = vec![RX_BLE_DATA];
        rx.extend_from_slice(&2u16.to_le_bytes());
        rx.extend_from_slice(&4u16.to_le_bytes());
        rx.extend_from_slice(nus_notify);
        s.inject_bt_frame(&rx).unwrap();
        let pkts = drain_events(&mut s);
        assert_eq!(pkts.len(), 1);
        assert_eq!(u16::from_le_bytes([pkts[0][1], pkts[0][2]]) & 0x0fff, 2);
        assert_eq!(&pkts[0][9..], nus_notify);

        // 5. Disconnect handle 1 while handle 2 stays connected
        hci_cmd(&mut s, DISCONNECT, &[1, 0, 0x13]);
        let evs = drain_events(&mut s);
        assert!(evs.iter().any(|e| e[1] == 0x05 && u16::from_le_bytes([e[4], e[5]]) == 1));
        s.take_bt_frames();

        // Handle 2 still exchanges ATT data cleanly
        s.inject_bt_frame(&rx).unwrap();
        assert_eq!(drain_events(&mut s).len(), 1);
    }
}
