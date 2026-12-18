# CrispWright / Brickwright Wasm Integration

This document describes the WebAssembly C-ABI exports added for Brickwright (`bw-board`) integration:

- **`esp32sim_bt_*`**: Raw binary Bluetooth link bridge for Classic Bluetooth (BR/EDR) and multi-peer BLE VHCI.
- **`esp32sim_bw_*`**: Generic breadboard pin bridge (`BwBoard`) for GPIO, RMT, GP-SPI, UART0/1/2, and ADC.

---

## 1. App-Store-Safe Static Non-JIT Wasm Build

For embedded hosts and Apple App Store targets where dynamic WebAssembly compilation is disallowed, build `esp32sim-wasm` with `--no-default-features`:

```sh
cargo build --release --target wasm32-unknown-unknown -p esp32sim-wasm --no-default-features
```

With `--no-default-features`:
- `wasm-jit`, `esp32sim-wasm-jit`, `riscv-rv32/wasm-jit-host`, and `xtensa-lx7/wasm-jit-host` are all disabled.
- The resulting `.wasm` module has **zero JIT imports** (`env.host_jit_compile` and `env.host_jit_release` are absent); its sole host import is `env.host_log(ptr, len)`.
- All `esp32sim_bt_*` and `esp32sim_bw_*` C-ABI exports remain available.

---

## 2. Bluetooth Link Bridge (`esp32sim_bt_*`)

The virtual Bluetooth controller supports:
- **Multi-peer BLE VHCI** across ESP32, ESP32-S3, ESP32-C3, and ESP32-C6.
- **Classic Bluetooth (BR/EDR) HCI** on dual-mode ESP32 (mode `2` BR/EDR-only and mode `3` BTDM), including inquiry, remote-name requests, Legacy PIN and SSP Just Works pairing, encryption, and L2CAP/SDP/RFCOMM ACL routing on handles `0x0080..=0x0083` (up to 4 concurrent ACL links).

### Setup Sequence

1. Create the emulator (`esp32sim_new`) and load firmware/ROM images (`esp32sim_load`).
2. Before `esp32sim_boot`, enable the virtual controller using the application ELF symbols:
   ```c
   uint32_t esp32sim_ble_virtual(Emu *e, const uint8_t *elf_ptr, size_t elf_len);
   ```
3. Enable raw binary link bridging (routing `LinkEvent`s to the outbound bridge queue instead of the built-in virtual peer):
   ```c
   uint32_t esp32sim_bt_bridge_enable(Emu *e, uint32_t enabled);
   ```
4. Boot (`esp32sim_boot`).

### Exported Functions

| Export | Signature | Description |
| --- | --- | --- |
| `esp32sim_bt_bridge_enable` | `(e, enabled: u32) -> u32` | Enable (`!= 0`) or disable (`0`) binary BT link bridging. Requires `esp32sim_ble_virtual`. Returns `0` on success, `1` on error. |
| `esp32sim_bt_take` | `(e) -> usize` | Drain outbound frames (`controller -> host`, bounded at 256 frames) into the internal batch buffer and return the frame count. |
| `esp32sim_bt_ptr` | `(e, index: usize) -> *const u8` | Pointer to frame `index` from the last `esp32sim_bt_take`, or null if out of range. Valid until the next take or `esp32sim_delete`. |
| `esp32sim_bt_len` | `(e, index: usize) -> usize` | Byte length of frame `index`, or `0` if out of range. |
| `esp32sim_bt_inject` | `(e, ptr: *const u8, len: usize) -> u32` | Inject one inbound binary frame (`host -> controller`). Returns `0` on success, `1` on rejection. |

### Binary Frame Format (`esp-soc/src/ble/bridge.rs`)

All multi-byte integers are little-endian (`LE`).

#### Outbound (`controller -> host`)

| Tag | Constant | Payload Layout |
| --- | --- | --- |
| `0x01` | `TX_BLE_ADV` | `[adv_len: u8, adv[adv_len], rsp_len: u8, rsp[rsp_len]]` |
| `0x02` | `TX_BLE_ADV_STOP` | *(empty)* |
| `0x03` | `TX_BLE_SCAN_START` | `[active: u8]` |
| `0x04` | `TX_BLE_SCAN_STOP` | *(empty)* |
| `0x05` | `TX_BLE_CONNECTED` | `[handle: u16, addr_type: u8, addr[6], guest_central: u8]` |
| `0x06` | `TX_BLE_DISCONNECTED` | `[handle: u16, reason: u8]` |
| `0x07` | `TX_BLE_DATA` | `[handle: u16, cid: u16, pdu[..]]` |
| `0x10` | `TX_BREDR_INQUIRY_START` | *(empty)* |
| `0x11` | `TX_BREDR_CONNECTED` | `[handle: u16, addr[6], initiator: u8]` |
| `0x12` | `TX_BREDR_DISCONNECTED` | `[handle: u16, reason: u8]` |
| `0x13` | `TX_BREDR_ACL` | `[handle: u16, cid: u16, pdu[..]]` |
| `0x7f` | `TX_RESET` | *(empty)* |

#### Inbound (`host -> controller`)

| Tag | Constant | Payload Layout |
| --- | --- | --- |
| `0x01` | `RX_BLE_REPORT` | `[event_type: u8, addr_type: u8, addr[6], rssi: i8, active: u8, adv_len: u8, adv[adv_len], rsp_len: u8, rsp[rsp_len]]` (`event_type == 0x00` is connectable) |
| `0x02` | `RX_BLE_CONNECT` | `[addr_type: u8, addr[6]]` |
| `0x03` | `RX_BLE_DISCONNECT` | `[handle: u16, reason: u8]` |
| `0x04` | `RX_BLE_DATA` | `[handle: u16, cid: u16, pdu[..]]` |
| `0x10` | `RX_BREDR_DEVICE_ADD` | `[addr[6], cod[3], rssi: i8, ssp: u8, pin_len: u8, pin[pin_len], name_len: u8, name[name_len]]` |
| `0x11` | `RX_BREDR_DEVICES_CLEAR` | *(empty)* |
| `0x12` | `RX_BREDR_CONNECT_REQUEST` | `[addr[6], cod[3]]` |
| `0x13` | `RX_BREDR_DISCONNECT` | `[handle: u16, reason: u8]` |
| `0x14` | `RX_BREDR_ACL` | `[handle: u16, cid: u16, pdu[..]]` |

---

## 3. Breadboard Pin Bridge (`esp32sim_bw_*`)

`BwBoard` (`esp-soc/src/bw_board.rs`) attaches a generic `BoardModel` to capture digital/peripheral outputs and accept host-driven inputs. Call `esp32sim_bw_board_enable(e)` **before** `esp32sim_boot`.

### Exported Functions & Packed Layouts

| Subsystem | Exports | Wire Format (Little-Endian) |
| --- | --- | --- |
| **Board** | `esp32sim_bw_board_enable(e) -> u32` | Replaces the machine's board model with `BwBoard`. Returns `0` on success, `1` if already booted. |
| **GPIO** | `esp32sim_bw_gpio_set(e, pin: u8, level: u32) -> u32`<br>`esp32sim_bw_gpio_take(e) -> usize`<br>`esp32sim_bw_gpio_ptr(e) -> *const u8` | Input: `pin < 64`, `level != 0` drives high.<br>Output records (12 bytes each): `[cycle: u64, pin: u8, level: u8, reserved: u16]`. |
| **RMT** | `esp32sim_bw_rmt_take(e) -> usize`<br>`esp32sim_bw_rmt_ptr(e) -> *const u8` | Variable-length records (WS2812 / 38 kHz IR): `[pin: u8, reserved: u8, bit_count: u16, byte_len: u16, bytes[byte_len]]` (bits packed MSB-first). |
| **UART** | `esp32sim_bw_uart_rx(e, port: u32, ptr, len) -> u32`<br>`esp32sim_bw_uart_tx_take(e) -> usize`<br>`esp32sim_bw_uart_tx_ptr(e) -> *const u8` | `port` in `0..=2`.<br>TX records (16 bytes each): `[cycle: u64, baud: u32, port: u8, byte: u8, reserved: u16]`. |
| **GP-SPI** | `esp32sim_bw_spi_take(e) -> usize`<br>`esp32sim_bw_spi_ptr(e) -> *const u8`<br>`esp32sim_bw_spi_rx(e, ptr, len) -> u32` | `spi_rx` queues MISO bytes for the next transfer (e.g. `nRF24L01+`).<br>TX records: `[host: u8, miso: u8 (0xff if none), tx_len: u16, sclk: u64, mosi: u64, cs: u64, tx[tx_len]]`. |
| **ADC** | `esp32sim_bw_adc_set(e, pin: u8, raw: u16) -> u32` | Sets a 12-bit post-attenuation ADC reading (`0..=4095`) on `pin`. |

All `*_ptr` functions return null when the corresponding `*_take` returned `0`, and remain valid until the next `*_take` or `esp32sim_delete`.

---

## 4. Consumption by `bw-board`'s `Esp32BtAirAdapter`

In Brickwright (`bw-board`), `Esp32BtAirAdapter` binds an `esp32sim-wasm` instance to the shared virtual radio medium (`air.js`) and breadboard simulation loop:

1. **Initialization**:
   - Instantiates the static non-JIT `esp32sim_wasm.wasm` with only `env.host_log`.
   - Calls `esp32sim_new`, `esp32sim_bw_board_enable`, `esp32sim_load` (ROM, flash/app, ELF), `esp32sim_ble_virtual`, `esp32sim_bt_bridge_enable(e, 1)`, and `esp32sim_boot`.
2. **Per-Slice Input Delivery**:
   - Translates virtual air events from `air.js` (BLE advertisements/scan responses, peer connections/disconnections, ATT/L2CAP PDUs, and Classic BT BR/EDR device advertisements, connection requests, and RFCOMM/L2CAP ACL packets) into `RX_*` binary frames, copies them into Wasm memory via `esp32sim_alloc`, and calls `esp32sim_bt_inject` (freeing the buffer with `esp32sim_free`).
   - Drives breadboard pin/sensor states into the SoC via `esp32sim_bw_gpio_set`, `esp32sim_bw_adc_set`, `esp32sim_bw_uart_rx`, and `esp32sim_bw_spi_rx`.
3. **Execution**:
   - Advances the emulator by one slice with `esp32sim_run(e, cycles, unix_ms)`.
4. **Per-Slice Output Draining**:
   - Calls `esp32sim_bt_take(e)` and iterates `0..count`, reading each frame slice `(esp32sim_bt_ptr(e, i), esp32sim_bt_len(e, i))`. `Esp32BtAirAdapter` decodes the leading `TX_*` tag and forwards advertising, scanning, connection state transitions, and BLE/BR-EDR ACL PDUs to `air.js` for delivery to peer simulated devices.
   - Calls `esp32sim_bw_gpio_take`, `esp32sim_bw_rmt_take`, `esp32sim_bw_uart_tx_take`, and `esp32sim_bw_spi_take` to propagate pin edges, LED/IR frames, serial output, and SPI transactions back to the breadboard components.
