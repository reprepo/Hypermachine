//! VirtIO Input devices (`virtio-input`, device ID 18): Keyboard (Slot 3, IRQ 4) & Tablet (Slot 4, IRQ 5).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};

use super::{GuestMemory, VirtQueue, VirtioDevice, VIRTIO_F_VERSION_1, VIRTIO_ID_INPUT};

// VirtIO input config select constants (VirtIO 1.2 Section 5.8.2)
pub const VIRTIO_INPUT_CFG_UNSET: u8 = 0x00;
pub const VIRTIO_INPUT_CFG_ID_NAME: u8 = 0x01;
pub const VIRTIO_INPUT_CFG_ID_SERIAL: u8 = 0x02;
pub const VIRTIO_INPUT_CFG_ID_DEVIDS: u8 = 0x03;
pub const VIRTIO_INPUT_CFG_PROP_BITS: u8 = 0x10;
pub const VIRTIO_INPUT_CFG_EV_BITS: u8 = 0x11;
pub const VIRTIO_INPUT_CFG_ABS_INFO: u8 = 0x12;

// Linux evdev event types and common codes
pub const EV_SYN: u16 = 0x00;
pub const SYN_REPORT: u16 = 0x00;
pub const EV_KEY: u16 = 0x01;
pub const EV_ABS: u16 = 0x03;

pub const ABS_X: u16 = 0x00;
pub const ABS_Y: u16 = 0x01;
pub const ABS_MAX: u32 = 32767;

pub const BTN_LEFT: u16 = 0x110;
pub const BTN_RIGHT: u16 = 0x111;
pub const BTN_MIDDLE: u16 = 0x112;

const EVENTQ: usize = 0;
const STATUSQ: usize = 1;
const EVENT_WIRE_SIZE: usize = 8;

/// Single Linux `virtio_input_event` record (8 bytes little-endian on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct VirtioInputEvent {
    pub type_: u16,
    pub code: u16,
    pub value: u32,
}

impl VirtioInputEvent {
    #[inline]
    pub const fn new(type_: u16, code: u16, value: u32) -> Self {
        Self { type_, code, value }
    }

    #[inline]
    pub const fn syn_report() -> Self {
        Self {
            type_: EV_SYN,
            code: SYN_REPORT,
            value: 0,
        }
    }

    #[inline]
    pub fn to_le_bytes(self) -> [u8; EVENT_WIRE_SIZE] {
        let mut buf = [0u8; EVENT_WIRE_SIZE];
        buf[0..2].copy_from_slice(&self.type_.to_le_bytes());
        buf[2..4].copy_from_slice(&self.code.to_le_bytes());
        buf[4..8].copy_from_slice(&self.value.to_le_bytes());
        buf
    }
}

/// Thread-safe clonable handle for injecting host keyboard/mouse events into [`VirtioInput`].
#[derive(Debug, Clone)]
pub struct VirtioInputHandle {
    events: Arc<Mutex<VecDeque<VirtioInputEvent>>>,
}

impl VirtioInputHandle {
    pub fn new(events: Arc<Mutex<VecDeque<VirtioInputEvent>>>) -> Self {
        Self { events }
    }

    pub fn inner(&self) -> Arc<Mutex<VecDeque<VirtioInputEvent>>> {
        Arc::clone(&self.events)
    }

    /// Push a Linux key event (`EV_KEY`) followed by `EV_SYN/SYN_REPORT`.
    pub fn push_key(&self, linux_code: u16, pressed: bool) {
        let mut q = self.events.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(VirtioInputEvent::new(
            EV_KEY,
            linux_code,
            if pressed { 1 } else { 0 },
        ));
        q.push_back(VirtioInputEvent::syn_report());
    }

    /// Push an absolute pointer coordinate scaled into `0..=32767` followed by `EV_SYN/SYN_REPORT`.
    pub fn push_mouse_abs(&self, x: u32, y: u32, max_x: u32, max_y: u32) {
        let abs_x = if max_x == 0 {
            0
        } else {
            (((x.min(max_x) as u64) * (ABS_MAX as u64)) / (max_x as u64)) as u32
        };
        let abs_y = if max_y == 0 {
            0
        } else {
            (((y.min(max_y) as u64) * (ABS_MAX as u64)) / (max_y as u64)) as u32
        };
        let mut q = self.events.lock().unwrap_or_else(|e| e.into_inner());
        q.push_back(VirtioInputEvent::new(EV_ABS, ABS_X, abs_x));
        q.push_back(VirtioInputEvent::new(EV_ABS, ABS_Y, abs_y));
        q.push_back(VirtioInputEvent::syn_report());
    }

    /// Push a mouse button event (e.g. [`BTN_LEFT`], [`BTN_RIGHT`], [`BTN_MIDDLE`]) + `SYN_REPORT`.
    pub fn push_mouse_button(&self, btn_code: u16, pressed: bool) {
        self.push_key(btn_code, pressed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InputKind {
    Keyboard,
    Tablet,
}

/// VirtIO 1.2 input peripheral supporting both keyboard and absolute tablet pointer modes.
pub struct VirtioInput {
    kind: InputKind,
    select: u8,
    subsel: u8,
    events: Arc<Mutex<VecDeque<VirtioInputEvent>>>,
}

impl VirtioInput {
    /// Creates a `virtio-input` keyboard device (Slot 3, IRQ 4).
    pub fn keyboard() -> Self {
        Self {
            kind: InputKind::Keyboard,
            select: 0,
            subsel: 0,
            events: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Creates a `virtio-input` absolute tablet pointer device (`0..=32767` x `0..=32767`, Slot 4, IRQ 5).
    pub fn tablet() -> Self {
        Self {
            kind: InputKind::Tablet,
            select: 0,
            subsel: 0,
            events: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    /// Returns a cloned raw `Arc<Mutex<VecDeque<VirtioInputEvent>>>` event queue.
    pub fn events(&self) -> Arc<Mutex<VecDeque<VirtioInputEvent>>> {
        Arc::clone(&self.events)
    }

    /// Returns a clonable [`VirtioInputHandle`] with convenience push helpers.
    pub fn handle(&self) -> VirtioInputHandle {
        VirtioInputHandle::new(Arc::clone(&self.events))
    }

    /// Push a Linux key event (`EV_KEY`) + `EV_SYN/SYN_REPORT`.
    pub fn push_key(&self, linux_code: u16, pressed: bool) {
        self.handle().push_key(linux_code, pressed);
    }

    /// Push absolute pointer coordinates scaled to `0..=32767` + `EV_SYN/SYN_REPORT`.
    pub fn push_mouse_abs(&self, x: u32, y: u32, max_x: u32, max_y: u32) {
        self.handle().push_mouse_abs(x, y, max_x, max_y);
    }

    /// Push a mouse button press/release (`BTN_LEFT`, `BTN_RIGHT`, `BTN_MIDDLE`) + `EV_SYN/SYN_REPORT`.
    pub fn push_mouse_button(&self, btn_code: u16, pressed: bool) {
        self.handle().push_mouse_button(btn_code, pressed);
    }

    fn build_config_page(&self) -> [u8; 136] {
        let mut cfg = [0u8; 136];
        cfg[0] = self.select;
        cfg[1] = self.subsel;

        let payload_len: usize = match self.select {
            VIRTIO_INPUT_CFG_ID_NAME if self.subsel == 0 => {
                let name: &[u8] = match self.kind {
                    InputKind::Keyboard => b"IsoVM VirtIO Keyboard",
                    InputKind::Tablet => b"IsoVM VirtIO Tablet",
                };
                cfg[8..8 + name.len()].copy_from_slice(name);
                name.len()
            }
            VIRTIO_INPUT_CFG_ID_SERIAL if self.subsel == 0 => {
                let serial: &[u8] = match self.kind {
                    InputKind::Keyboard => b"isovm-kbd-0",
                    InputKind::Tablet => b"isovm-tablet-0",
                };
                cfg[8..8 + serial.len()].copy_from_slice(serial);
                serial.len()
            }
            VIRTIO_INPUT_CFG_ID_DEVIDS if self.subsel == 0 => {
                let product: u16 = match self.kind {
                    InputKind::Keyboard => 0x0001,
                    InputKind::Tablet => 0x0002,
                };
                cfg[8..10].copy_from_slice(&0x0006u16.to_le_bytes()); // BUS_VIRTUAL
                cfg[10..12].copy_from_slice(&0x0627u16.to_le_bytes()); // vendor
                cfg[12..14].copy_from_slice(&product.to_le_bytes());
                cfg[14..16].copy_from_slice(&0x0001u16.to_le_bytes()); // version
                8
            }
            VIRTIO_INPUT_CFG_PROP_BITS if self.subsel == 0 => 0,
            VIRTIO_INPUT_CFG_EV_BITS => match (self.kind, self.subsel as u16) {
                (InputKind::Keyboard, EV_KEY) => {
                    // Advertise Linux keycodes 1..=248 so virtio_input registers a full keyboard.
                    for code in 1usize..=248 {
                        cfg[8 + (code / 8)] |= 1 << (code % 8);
                    }
                    32
                }
                (InputKind::Tablet, EV_KEY) => {
                    // Advertise mouse buttons BTN_LEFT..=BTN_EXTRA (0x110..=0x114).
                    for code in 0x110usize..=0x114 {
                        cfg[8 + (code / 8)] |= 1 << (code % 8);
                    }
                    36
                }
                (InputKind::Tablet, EV_ABS) => {
                    // Advertise ABS_X (0) and ABS_Y (1).
                    cfg[8] = (1 << ABS_X) | (1 << ABS_Y);
                    1
                }
                _ => 0,
            },
            VIRTIO_INPUT_CFG_ABS_INFO => match (self.kind, self.subsel as u16) {
                (InputKind::Tablet, ABS_X) | (InputKind::Tablet, ABS_Y) => {
                    // struct virtio_input_absinfo { min, max, fuzz, flat, res }
                    cfg[8..12].copy_from_slice(&0u32.to_le_bytes()); // min
                    cfg[12..16].copy_from_slice(&ABS_MAX.to_le_bytes()); // max = 32767
                    cfg[16..20].copy_from_slice(&0u32.to_le_bytes()); // fuzz
                    cfg[20..24].copy_from_slice(&0u32.to_le_bytes()); // flat
                    cfg[24..28].copy_from_slice(&0u32.to_le_bytes()); // res
                    20
                }
                _ => 0,
            },
            _ => 0,
        };

        cfg[2] = payload_len as u8;
        cfg
    }
}

impl VirtioDevice for VirtioInput {
    fn name(&self) -> &str {
        match self.kind {
            InputKind::Keyboard => "virtio-input-kbd",
            InputKind::Tablet => "virtio-input-tablet",
        }
    }

    fn device_id(&self) -> u32 {
        VIRTIO_ID_INPUT
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        2
    }

    fn read_config(&self, offset: u64, data: &mut [u8]) {
        let cfg = self.build_config_page();
        let off = offset as usize;
        for (i, dst) in data.iter_mut().enumerate() {
            *dst = cfg.get(off + i).copied().unwrap_or(0);
        }
    }

    fn write_config(&mut self, offset: u64, data: &[u8]) {
        for (i, &byte) in data.iter().enumerate() {
            match offset + i as u64 {
                0 => self.select = byte,
                1 => self.subsel = byte,
                _ => {}
            }
        }
    }

    fn reset(&mut self) {
        self.select = 0;
        self.subsel = 0;
        let mut q = self.events.lock().unwrap_or_else(|e| e.into_inner());
        q.clear();
    }

    fn process_queues(
        &mut self,
        queues: &mut [VirtQueue],
        mem: &mut GuestMemory<'_>,
    ) -> (bool, bool) {
        let mut used_notify = false;

        // Queue 0 (eventq): deliver queued host input events to available guest descriptors.
        if let Some(eventq) = queues.get_mut(EVENTQ) {
            let mut pending = self.events.lock().unwrap_or_else(|e| e.into_inner());
            while eventq.has_avail(mem) {
                let Some(ev) = pending.pop_front() else {
                    break;
                };
                let Some(chain) = eventq.pop_chain(mem) else {
                    pending.push_front(ev);
                    break;
                };
                let bytes = ev.to_le_bytes();
                let written = chain.write_all(mem, &bytes).unwrap_or(0);
                eventq.push_used(mem, chain.head_index, written as u32);
                used_notify = true;
            }
        }

        // Queue 1 (statusq): consume LED/status feedback buffers from guest.
        if let Some(statusq) = queues.get_mut(STATUSQ) {
            while let Some(chain) = statusq.pop_chain(mem) {
                statusq.push_used(mem, chain.head_index, 0);
                used_notify = true;
            }
        }

        (used_notify, false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::virtio::test_util::{init_device, set_driver_ok, TestQueue, TEST_DRAM_BASE};
    use crate::virtio::{VirtioMmio, REG_CONFIG_SPACE, VRING_DESC_F_WRITE};
    use rv64_core::MmioDevice;

    #[test]
    fn virtio_input_keyboard_config_and_key_dma() {
        let kbd = VirtioInput::keyboard();
        let handle = kbd.handle();
        let mut mmio = VirtioMmio::new(kbd);
        let mut dram = vec![0u8; 64 * 1024];

        init_device(&mut mmio);

        // Query ID_NAME via select/subsel in config space.
        mmio.write(REG_CONFIG_SPACE, 1, VIRTIO_INPUT_CFG_ID_NAME as u64);
        mmio.write(REG_CONFIG_SPACE + 1, 1, 0);
        let size = mmio.read(REG_CONFIG_SPACE + 2, 1) as usize;
        assert_eq!(size, b"IsoVM VirtIO Keyboard".len());
        let mut name = vec![0u8; size];
        for (i, dst) in name.iter_mut().enumerate() {
            *dst = mmio.read(REG_CONFIG_SPACE + 8 + i as u64, 1) as u8;
        }
        assert_eq!(&name, b"IsoVM VirtIO Keyboard");

        // Query EV_BITS for EV_KEY.
        mmio.write(REG_CONFIG_SPACE, 1, VIRTIO_INPUT_CFG_EV_BITS as u64);
        mmio.write(REG_CONFIG_SPACE + 1, 1, EV_KEY as u64);
        assert_eq!(mmio.read(REG_CONFIG_SPACE + 2, 1), 32);

        // Set up eventq with 2 writable 8-byte descriptors.
        let mut eventq = TestQueue::setup(&mut mmio, 0, 16, TEST_DRAM_BASE + 0x1000);
        set_driver_ok(&mut mmio);

        let ev0_gpa = TEST_DRAM_BASE + 0x4000;
        let ev1_gpa = TEST_DRAM_BASE + 0x4010;
        eventq.write_desc(&mut dram, 0, ev0_gpa, 8, VRING_DESC_F_WRITE, 0);
        eventq.write_desc(&mut dram, 1, ev1_gpa, 8, VRING_DESC_F_WRITE, 0);
        eventq.push_avail(&mut dram, 0);
        eventq.push_avail(&mut dram, 1);

        // Polling with no events leaves descriptors untouched.
        assert!(!mmio.poll(&mut dram, TEST_DRAM_BASE));
        assert!(eventq.pop_used(&mut dram).is_none());

        // Inject key press (KEY_A = 30) -> emits EV_KEY + SYN_REPORT.
        handle.push_key(30, true);
        assert!(mmio.poll(&mut dram, TEST_DRAM_BASE));

        let (id0, len0) = eventq.pop_used(&mut dram).unwrap();
        let (id1, len1) = eventq.pop_used(&mut dram).unwrap();
        assert_eq!((id0, len0), (0, 8));
        assert_eq!((id1, len1), (1, 8));

        let mem = GuestMemory::new(&mut dram, TEST_DRAM_BASE);
        assert_eq!(mem.read_u16(ev0_gpa), Some(EV_KEY));
        assert_eq!(mem.read_u16(ev0_gpa + 2), Some(30));
        assert_eq!(mem.read_u32(ev0_gpa + 4), Some(1));

        assert_eq!(mem.read_u16(ev1_gpa), Some(EV_SYN));
        assert_eq!(mem.read_u16(ev1_gpa + 2), Some(SYN_REPORT));
        assert_eq!(mem.read_u32(ev1_gpa + 4), Some(0));
    }

    #[test]
    fn virtio_input_tablet_abs_info_and_scaling() {
        let tablet = VirtioInput::tablet();
        let handle = tablet.handle();
        let mut mmio = VirtioMmio::new(tablet);

        init_device(&mut mmio);

        // Query ABS_INFO for ABS_X -> max = 32767.
        mmio.write(REG_CONFIG_SPACE, 1, VIRTIO_INPUT_CFG_ABS_INFO as u64);
        mmio.write(REG_CONFIG_SPACE + 1, 1, ABS_X as u64);
        assert_eq!(mmio.read(REG_CONFIG_SPACE + 2, 1), 20);
        assert_eq!(mmio.read(REG_CONFIG_SPACE + 8, 4), 0); // min
        assert_eq!(mmio.read(REG_CONFIG_SPACE + 12, 4), ABS_MAX as u64); // max

        // Verify mouse abs scaling + SYN_REPORT.
        handle.push_mouse_abs(500, 1000, 1000, 1000);
        let q = handle.inner();
        let mut guard = q.lock().unwrap();
        assert_eq!(guard.pop_front(), Some(VirtioInputEvent::new(EV_ABS, ABS_X, 16383)));
        assert_eq!(guard.pop_front(), Some(VirtioInputEvent::new(EV_ABS, ABS_Y, 32767)));
        assert_eq!(guard.pop_front(), Some(VirtioInputEvent::syn_report()));
    }
}
