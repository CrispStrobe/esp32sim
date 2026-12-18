//! Brickwright breadboard pin bridge (`BwBoard`).
//!
//! A generic `BoardModel` that captures GPIO output edges/levels, RMT bit frames
//! (WS2812 / 38 kHz IR), GP-SPI transfers (`nRF24L01+`), and UART0/1/2 TX/RX, while
//! accepting host-injected GPIO inputs, UART RX bytes, SPI MISO responses, and ADC
//! readings through a shared `BwBoardHandle`.
use crate::board::{BoardEdge, BoardModel, SpiPins, VirtualCycle};
use crate::uart::{UartInput, UartRoute};
use std::cell::RefCell;
use std::collections::VecDeque;
use std::rc::Rc;

const GPIO_QUEUE_MAX: usize = 4096;
const RMT_QUEUE_MAX: usize = 256;
const SPI_QUEUE_MAX: usize = 256;
const UART_TX_QUEUE_MAX: usize = 4096;

/// One captured GPIO output edge.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BwGpioEvent {
    pub cycle: VirtualCycle,
    pub pin: u8,
    pub level: bool,
}

/// One captured RMT frame on `pin`, with bits packed MSB-first into `bytes`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BwRmtFrame {
    pub pin: u8,
    pub bit_count: u16,
    pub bytes: Vec<u8>,
}

/// One captured GP-SPI transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BwSpiTransfer {
    pub host: u8,
    pub pins: SpiPins,
    pub tx: Vec<u8>,
}

/// One captured UART TX byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BwUartTx {
    pub cycle: VirtualCycle,
    pub port: u8,
    pub tx_pins: u64,
    pub baud: u32,
    pub byte: u8,
}

pub struct BwBoardState {
    pub output_mask: u64,
    pub enable_mask: u64,
    pub gpio_events_total: u64,
    pub gpio_out: VecDeque<BwGpioEvent>,
    pub rmt_out: VecDeque<BwRmtFrame>,
    pub spi_out: VecDeque<BwSpiTransfer>,
    pub spi_rx: VecDeque<Vec<u8>>,
    pub uart_tx_out: VecDeque<BwUartTx>,
    pub uart_rx_in: VecDeque<UartInput>,
    pub input_levels: [Option<bool>; 64],
    pub pending_edges: Vec<BoardEdge>,
    pub adc_raw: [Option<u16>; 64],
}

impl Default for BwBoardState {
    fn default() -> Self {
        Self {
            output_mask: 0,
            enable_mask: 0,
            gpio_events_total: 0,
            gpio_out: VecDeque::new(),
            rmt_out: VecDeque::new(),
            spi_out: VecDeque::new(),
            spi_rx: VecDeque::new(),
            uart_tx_out: VecDeque::new(),
            uart_rx_in: VecDeque::new(),
            input_levels: [None; 64],
            pending_edges: Vec::new(),
            adc_raw: [None; 64],
        }
    }
}

/// Shared handle to a `BwBoard`'s state (mirrors `ble::Link` and `netcap::NetTap`).
#[derive(Clone, Default)]
pub struct BwBoardHandle(pub Rc<RefCell<BwBoardState>>);

impl BwBoardHandle {
    /// Inject a host GPIO input level at `cycle` (delivered via `take_edges` and `input_levels`).
    pub fn set_gpio_input(&self, cycle: VirtualCycle, pin: u8, level: bool) {
        if pin >= 64 {
            return;
        }
        let mut s = self.0.borrow_mut();
        s.input_levels[pin as usize] = Some(level);
        s.pending_edges.push(BoardEdge { cycle, pin, level });
    }

    /// Record a host-injected 12-bit ADC reading (0..=4095) for `pin`.
    pub fn set_adc(&self, pin: u8, raw: u16) -> bool {
        if pin >= 64 || raw > 4095 {
            return false;
        }
        self.0.borrow_mut().adc_raw[pin as usize] = Some(raw);
        true
    }

    /// Queue bytes to be delivered into a pin-routed UART RX on the next board tick.
    pub fn push_uart_rx(&self, pin: u8, baud: u32, data: Vec<u8>) {
        if data.is_empty() {
            return;
        }
        self.0.borrow_mut().uart_rx_in.push_back(UartInput::new(pin, baud, data));
    }

    /// Queue a MISO response buffer for the next GP-SPI transaction (e.g. `nRF24L01+` register read).
    pub fn push_spi_rx(&self, data: Vec<u8>) {
        let mut s = self.0.borrow_mut();
        if s.spi_rx.len() >= SPI_QUEUE_MAX {
            s.spi_rx.pop_front();
        }
        s.spi_rx.push_back(data);
    }

    /// Drain captured GPIO output edges.
    pub fn take_gpio_events(&self) -> Vec<BwGpioEvent> {
        self.0.borrow_mut().gpio_out.drain(..).collect()
    }

    /// Drain captured GPIO output edges packed as 12-byte little-endian records:
    /// `[cycle: u64 LE, pin: u8, level: u8, reserved: u16]`.
    pub fn take_gpio_packed(&self) -> Vec<u8> {
        let events = self.take_gpio_events();
        let mut out = Vec::with_capacity(events.len() * 12);
        for ev in events {
            out.extend_from_slice(&ev.cycle.to_le_bytes());
            out.push(ev.pin);
            out.push(u8::from(ev.level));
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out
    }

    /// Drain captured RMT frames.
    pub fn take_rmt_frames(&self) -> Vec<BwRmtFrame> {
        self.0.borrow_mut().rmt_out.drain(..).collect()
    }

    /// Drain captured RMT frames packed as variable-length little-endian records:
    /// `[pin: u8, reserved: u8, bit_count: u16 LE, byte_len: u16 LE, bytes[byte_len]]`.
    pub fn take_rmt_packed(&self) -> Vec<u8> {
        let frames = self.take_rmt_frames();
        let mut out = Vec::new();
        for f in frames {
            out.push(f.pin);
            out.push(0);
            out.extend_from_slice(&f.bit_count.to_le_bytes());
            out.extend_from_slice(&(f.bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&f.bytes);
        }
        out
    }

    /// Drain captured GP-SPI transfers.
    pub fn take_spi_transfers(&self) -> Vec<BwSpiTransfer> {
        self.0.borrow_mut().spi_out.drain(..).collect()
    }

    /// Drain captured GP-SPI transfers packed as variable-length little-endian records:
    /// `[host: u8, miso: u8 (0xff if none), tx_len: u16 LE, sclk: u64 LE, mosi: u64 LE, cs: u64 LE, tx[tx_len]]`.
    pub fn take_spi_packed(&self) -> Vec<u8> {
        let transfers = self.take_spi_transfers();
        let mut out = Vec::new();
        for t in transfers {
            out.push(t.host);
            out.push(t.pins.miso.unwrap_or(0xff));
            out.extend_from_slice(&(t.tx.len() as u16).to_le_bytes());
            out.extend_from_slice(&t.pins.sclk.to_le_bytes());
            out.extend_from_slice(&t.pins.mosi.to_le_bytes());
            out.extend_from_slice(&t.pins.cs.to_le_bytes());
            out.extend_from_slice(&t.tx);
        }
        out
    }

    /// Drain captured UART TX bytes.
    pub fn take_uart_tx(&self) -> Vec<BwUartTx> {
        self.0.borrow_mut().uart_tx_out.drain(..).collect()
    }

    /// Drain captured UART TX bytes packed as 16-byte little-endian records:
    /// `[cycle: u64 LE, baud: u32 LE, port: u8, byte: u8, reserved: u16]`.
    pub fn take_uart_tx_packed(&self) -> Vec<u8> {
        let items = self.take_uart_tx();
        let mut out = Vec::with_capacity(items.len() * 16);
        for u in items {
            out.extend_from_slice(&u.cycle.to_le_bytes());
            out.extend_from_slice(&u.baud.to_le_bytes());
            out.push(u.port);
            out.push(u.byte);
            out.extend_from_slice(&0u16.to_le_bytes());
        }
        out
    }
}

/// Brickwright breadboard `BoardModel`.
pub struct BwBoard {
    handle: BwBoardHandle,
}

impl BwBoard {
    pub fn new() -> (Self, BwBoardHandle) {
        let handle = BwBoardHandle::default();
        (Self { handle: handle.clone() }, handle)
    }

    pub fn handle(&self) -> BwBoardHandle {
        self.handle.clone()
    }
}

impl Default for BwBoard {
    fn default() -> Self {
        Self::new().0
    }
}

fn pack_bits_msb(bits: &[bool]) -> Vec<u8> {
    let mut bytes = vec![0u8; bits.len().div_ceil(8)];
    for (i, &bit) in bits.iter().enumerate() {
        if bit {
            bytes[i / 8] |= 1 << (7 - (i % 8));
        }
    }
    bytes
}

impl BoardModel for BwBoard {
    fn name(&self) -> &'static str {
        "brickwright"
    }

    fn gpio_output_at(&mut self, cycle: VirtualCycle, changes: &[(u8, bool)], enabled: u64, output: u64) {
        let mut s = self.handle.0.borrow_mut();
        s.enable_mask = enabled;
        s.output_mask = output;
        for &(pin, level) in changes {
            s.gpio_events_total += 1;
            if s.gpio_out.len() >= GPIO_QUEUE_MAX {
                s.gpio_out.pop_front();
            }
            s.gpio_out.push_back(BwGpioEvent { cycle, pin, level });
        }
    }

    fn rmt_frame(&mut self, pin: u8, bits: &[bool]) {
        if bits.is_empty() {
            return;
        }
        let bit_count = bits.len().min(u16::MAX as usize) as u16;
        let bytes = pack_bits_msb(&bits[..bit_count as usize]);
        let mut s = self.handle.0.borrow_mut();
        if s.rmt_out.len() >= RMT_QUEUE_MAX {
            s.rmt_out.pop_front();
        }
        s.rmt_out.push_back(BwRmtFrame { pin, bit_count, bytes });
    }

    fn uses_spi_pins(&self) -> bool {
        true
    }

    fn spi_transfer_pins(&mut self, host: u8, pins: SpiPins, tx: &[u8], rx_len: usize) -> Vec<u8> {
        let mut s = self.handle.0.borrow_mut();
        if s.spi_out.len() >= SPI_QUEUE_MAX {
            s.spi_out.pop_front();
        }
        s.spi_out.push_back(BwSpiTransfer {
            host,
            pins,
            tx: tx.to_vec(),
        });
        let mut rx = s.spi_rx.pop_front().unwrap_or_default();
        rx.resize(rx_len, 0xff);
        rx
    }

    fn uses_uart_pins(&self) -> bool {
        true
    }

    fn uart_tx(&mut self, cycle: VirtualCycle, route: UartRoute, byte: u8) {
        let mut s = self.handle.0.borrow_mut();
        if s.uart_tx_out.len() >= UART_TX_QUEUE_MAX {
            s.uart_tx_out.pop_front();
        }
        s.uart_tx_out.push_back(BwUartTx {
            cycle,
            port: route.port as u8,
            tx_pins: route.tx_pins,
            baud: route.baud.unwrap_or(0),
            byte,
        });
    }

    fn uart_rx(&mut self, _cycle: VirtualCycle) -> Vec<UartInput> {
        self.handle.0.borrow_mut().uart_rx_in.drain(..).collect()
    }

    fn gpio_events(&self) -> u64 {
        self.handle.0.borrow().gpio_events_total
    }

    fn input_levels(&self) -> Vec<(u8, bool)> {
        let s = self.handle.0.borrow();
        s.input_levels
            .iter()
            .enumerate()
            .filter_map(|(pin, level)| level.map(|l| (pin as u8, l)))
            .collect()
    }

    fn uses_gpio_edges(&self) -> bool {
        true
    }

    fn take_edges(&mut self) -> Vec<BoardEdge> {
        std::mem::take(&mut self.handle.0.borrow_mut().pending_edges)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gpio_edges_and_host_inputs_roundtrip() {
        let (mut board, handle) = BwBoard::new();
        board.gpio_output_at(1000, &[(2, true), (4, false)], 0b10100, 0b00100);
        assert_eq!(board.gpio_events(), 2);
        let packed = handle.take_gpio_packed();
        assert_eq!(packed.len(), 24);
        assert_eq!(u64::from_le_bytes(packed[0..8].try_into().unwrap()), 1000);
        assert_eq!((packed[8], packed[9]), (2, 1));
        assert_eq!((packed[20], packed[21]), (4, 0));
        assert!(handle.take_gpio_packed().is_empty());

        handle.set_gpio_input(2000, 15, true);
        assert_eq!(board.input_levels(), vec![(15, true)]);
        assert_eq!(
            board.take_edges(),
            vec![BoardEdge { cycle: 2000, pin: 15, level: true }]
        );
        assert!(board.take_edges().is_empty());
    }

    #[test]
    fn rmt_frame_packs_ws2812_and_ir_bits() {
        let (mut board, handle) = BwBoard::new();
        // WS2812 GRB = 0xAA, 0x55, 0x0F (24 bits)
        let mut bits = Vec::with_capacity(24);
        for byte in [0xAAu8, 0x55, 0x0F] {
            for b in (0..8).rev() {
                bits.push((byte >> b) & 1 != 0);
            }
        }
        board.rmt_frame(18, &bits);
        let frames = handle.take_rmt_frames();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].pin, 18);
        assert_eq!(frames[0].bit_count, 24);
        assert_eq!(frames[0].bytes, vec![0xAA, 0x55, 0x0F]);

        // Packed wire format check
        board.rmt_frame(19, &[true, false, true]);
        let packed = handle.take_rmt_packed();
        assert_eq!(packed, vec![19, 0, 3, 0, 1, 0, 0b1010_0000]);
    }

    #[test]
    fn spi_transfer_and_uart_tx_rx_hooks() {
        let (mut board, handle) = BwBoard::new();
        assert!(board.uses_spi_pins());
        assert!(board.uses_uart_pins());

        // Simulated nRF24L01+ STATUS + CONFIG read over SPI
        handle.push_spi_rx(vec![0x0E, 0x0A]);
        let pins = SpiPins { sclk: 1 << 18, mosi: 1 << 23, miso: Some(19), cs: 1 << 5 };
        let rx = board.spi_transfer_pins(2, pins, &[0x00, 0xFF], 2);
        assert_eq!(rx, vec![0x0E, 0x0A]);
        let transfers = handle.take_spi_transfers();
        assert_eq!(transfers.len(), 1);
        assert_eq!(transfers[0].host, 2);
        assert_eq!(transfers[0].pins, pins);
        assert_eq!(transfers[0].tx, vec![0x00, 0xFF]);

        // UART TX capture & UART RX injection
        let route = UartRoute::new(2, 1 << 17, Some(16), Some(115_200));
        board.uart_tx(5000, route, b'A');
        let tx = handle.take_uart_tx();
        assert_eq!(tx.len(), 1);
        assert_eq!((tx[0].port, tx[0].baud, tx[0].byte), (2, 115_200, b'A'));

        handle.push_uart_rx(16, 115_200, b"OK\n".to_vec());
        let rx_items = board.uart_rx(6000);
        assert_eq!(rx_items.len(), 1);
        assert_eq!((rx_items[0].pin, rx_items[0].baud), (16, 115_200));
        assert_eq!(rx_items[0].data, b"OK\n");

        // ADC mirror
        assert!(handle.set_adc(34, 2048));
        assert!(!handle.set_adc(34, 4096));
    }
}
