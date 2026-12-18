//! C-ABI WebAssembly exports for the Brickwright breadboard pin bridge (`BwBoard`).
use super::{bytes, log, Emu};

/// Attach a `BwBoard` to the active machine, replacing its current board model.
/// Captures GPIO output edges, RMT frames (WS2812 / IR), SPI transfers (`nRF24L01+`),
/// and UART0/1/2 TX/RX. Returns 0 on success, 1 after boot.
///
/// # Safety
/// `e` must be a live emulator with exclusive access for this call.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_board_enable(e: *mut Emu) -> u32 {
    let e = unsafe { &mut *e };
    if e.booted {
        log("[emu] bw_board must be enabled before boot");
        return 1;
    }
    let (board, handle) = esp_soc::bw_board::BwBoard::new();
    e.m.set_board(Box::new(board));
    e.bw_board = Some(handle);
    0
}

/// Drive a host GPIO input level on `pin` (nonzero = high, zero = low).
/// Updates both the SoC GPIO input pad and the attached `BwBoard` (if enabled).
/// Returns 0 on success, 1 if `pin >= 64`.
///
/// # Safety
/// `e` must be a live emulator with exclusive access for this call.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_gpio_set(e: *mut Emu, pin: u8, level: u32) -> u32 {
    if pin >= 64 {
        return 1;
    }
    let e = unsafe { &mut *e };
    let high = level != 0;
    let cycle = e.m.bus().cycles();
    e.m.bus().gpio_set_input(pin, high);
    if let Some(bw) = &e.bw_board {
        bw.set_gpio_input(cycle, pin, high);
    }
    0
}

/// Drain captured GPIO output edges into an internal packed buffer and return its byte length.
/// Each record is 12 bytes LE: `[cycle: u64, pin: u8, level: u8, reserved: u16]`.
/// Read the bytes via `esp32sim_bw_gpio_ptr`.
///
/// # Safety
/// `e` must be a live emulator with exclusive access for this call.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_gpio_take(e: *mut Emu) -> usize {
    let e = unsafe { &mut *e };
    e.bw_gpio_out = e
        .bw_board
        .as_ref()
        .map_or_else(Vec::new, |bw| bw.take_gpio_packed());
    e.bw_gpio_out.len()
}

/// Pointer to the packed GPIO edge buffer from the last `esp32sim_bw_gpio_take`.
///
/// # Safety
/// `e` must be live and readable. The returned bytes must not be modified.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_gpio_ptr(e: *const Emu) -> *const u8 {
    let out = &unsafe { &*e }.bw_gpio_out;
    if out.is_empty() { std::ptr::null() } else { out.as_ptr() }
}

/// Drain captured RMT symbol frames into an internal packed buffer and return its byte length.
/// Each frame is `[pin: u8, reserved: u8, bit_count: u16 LE, byte_len: u16 LE, bytes[byte_len]]`.
/// Read the bytes via `esp32sim_bw_rmt_ptr`.
///
/// # Safety
/// `e` must be a live emulator with exclusive access for this call.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_rmt_take(e: *mut Emu) -> usize {
    let e = unsafe { &mut *e };
    e.bw_rmt_out = e
        .bw_board
        .as_ref()
        .map_or_else(Vec::new, |bw| bw.take_rmt_packed());
    e.bw_rmt_out.len()
}

/// Pointer to the packed RMT frame buffer from the last `esp32sim_bw_rmt_take`.
///
/// # Safety
/// `e` must be live and readable. The returned bytes must not be modified.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_rmt_ptr(e: *const Emu) -> *const u8 {
    let out = &unsafe { &*e }.bw_rmt_out;
    if out.is_empty() { std::ptr::null() } else { out.as_ptr() }
}

/// Inject UART RX bytes into UART `port` (`0`, `1`, or `2`).
/// Returns 0 on success, 1 for an out-of-range port or null pointer with nonzero length.
///
/// # Safety
/// `e` must be live and exclusive; `ptr` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_uart_rx(e: *mut Emu, port: u32, ptr: *const u8, len: usize) -> u32 {
    if port > 2 || (len > 0 && ptr.is_null()) {
        return 1;
    }
    let e = unsafe { &mut *e };
    let data = unsafe { bytes(ptr, len) };
    e.m.bus().uart_input(port as usize, data);
    0
}

/// Drain captured UART TX bytes into an internal packed buffer and return its byte length.
/// Each record is 16 bytes LE: `[cycle: u64, baud: u32, port: u8, byte: u8, reserved: u16]`.
///
/// # Safety
/// `e` must be a live emulator with exclusive access for this call.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_uart_tx_take(e: *mut Emu) -> usize {
    let e = unsafe { &mut *e };
    e.bw_uart_tx_out = e
        .bw_board
        .as_ref()
        .map_or_else(Vec::new, |bw| bw.take_uart_tx_packed());
    e.bw_uart_tx_out.len()
}

/// Pointer to the packed UART TX buffer from the last `esp32sim_bw_uart_tx_take`.
///
/// # Safety
/// `e` must be live and readable. The returned bytes must not be modified.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_uart_tx_ptr(e: *const Emu) -> *const u8 {
    let out = &unsafe { &*e }.bw_uart_tx_out;
    if out.is_empty() { std::ptr::null() } else { out.as_ptr() }
}

/// Drain captured GP-SPI transfers into an internal packed buffer and return its byte length.
/// Each record is `[host: u8, miso: u8, tx_len: u16 LE, sclk: u64 LE, mosi: u64 LE, cs: u64 LE, tx[tx_len]]`.
///
/// # Safety
/// `e` must be a live emulator with exclusive access for this call.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_spi_take(e: *mut Emu) -> usize {
    let e = unsafe { &mut *e };
    e.bw_spi_out = e
        .bw_board
        .as_ref()
        .map_or_else(Vec::new, |bw| bw.take_spi_packed());
    e.bw_spi_out.len()
}

/// Pointer to the packed GP-SPI transfer buffer from the last `esp32sim_bw_spi_take`.
///
/// # Safety
/// `e` must be live and readable. The returned bytes must not be modified.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_spi_ptr(e: *const Emu) -> *const u8 {
    let out = &unsafe { &*e }.bw_spi_out;
    if out.is_empty() { std::ptr::null() } else { out.as_ptr() }
}

/// Queue a MISO response buffer for the next GP-SPI transaction on the attached `BwBoard`.
/// Returns 0 on success, 1 if `BwBoard` is not enabled or `ptr` is null with nonzero length.
///
/// # Safety
/// `e` must be live and exclusive; `ptr` must be readable for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_spi_rx(e: *mut Emu, ptr: *const u8, len: usize) -> u32 {
    if len > 0 && ptr.is_null() {
        return 1;
    }
    let e = unsafe { &mut *e };
    let Some(bw) = &e.bw_board else {
        return 1;
    };
    bw.push_spi_rx(unsafe { bytes(ptr, len) }.to_vec());
    0
}

/// Set a post-attenuation 12-bit ADC input reading (`0..=4095`) on `pin`.
/// Returns 0 on success, 1 for unsupported pins or counts above 4095.
///
/// # Safety
/// `e` must be a live emulator with exclusive access for this call.
#[no_mangle]
pub unsafe extern "C" fn esp32sim_bw_adc_set(e: *mut Emu, pin: u8, raw: u16) -> u32 {
    if raw > 4095 {
        return 1;
    }
    let e = unsafe { &mut *e };
    if let Some(bw) = &e.bw_board {
        bw.set_adc(pin, raw);
    }
    u32::from(!e.m.bus().adc_set_raw(pin, raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{esp32sim_bt_bridge_enable, esp32sim_bt_len, esp32sim_bt_ptr, esp32sim_bt_take, esp32sim_delete, esp32sim_new};

    #[test]
    fn bw_board_and_bt_bridge_c_abi_exports() {
        let name = b"esp32";
        unsafe {
            let e = esp32sim_new(name.as_ptr(), name.len(), 4, 0);
            assert!(!e.is_null());

            // Enable BwBoard before boot
            assert_eq!(esp32sim_bw_board_enable(e), 0);
            assert_eq!(esp32sim_bw_gpio_set(e, 2, 1), 0);
            assert_eq!(esp32sim_bw_gpio_set(e, 64, 1), 1);

            // Empty drains return 0 / null
            assert_eq!(esp32sim_bw_gpio_take(e), 0);
            assert!(esp32sim_bw_gpio_ptr(e).is_null());
            assert_eq!(esp32sim_bw_rmt_take(e), 0);
            assert!(esp32sim_bw_rmt_ptr(e).is_null());

            // UART RX injection on UART0/1/2
            let msg = b"hello";
            assert_eq!(esp32sim_bw_uart_rx(e, 0, msg.as_ptr(), msg.len()), 0);
            assert_eq!(esp32sim_bw_uart_rx(e, 3, msg.as_ptr(), msg.len()), 1);

            // ADC out-of-range check
            assert_eq!(esp32sim_bw_adc_set(e, 34, 4096), 1);

            // BT bridge fails cleanly before virtual BLE is enabled, and take returns 0
            assert_eq!(esp32sim_bt_bridge_enable(e, 1), 1);
            assert_eq!(esp32sim_bt_take(e), 0);
            assert!(esp32sim_bt_ptr(e, 0).is_null());
            assert_eq!(esp32sim_bt_len(e, 0), 0);

            esp32sim_delete(e);
        }
    }
}
