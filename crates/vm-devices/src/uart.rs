//! NS16550A UART serial console peripheral implementing [`rv64_core::MmioDevice`].

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use rv64_core::MmioDevice;
use serde::{Deserialize, Serialize};
use zeroize::Zeroize;

// Register offsets
const REG_RBR_THR_DLL: u64 = 0;
const REG_IER_DLM: u64 = 1;
const REG_IIR_FCR: u64 = 2;
const REG_LCR: u64 = 3;
const REG_MCR: u64 = 4;
const REG_LSR: u64 = 5;
const REG_MSR: u64 = 6;
const REG_SCR: u64 = 7;

// IER bits
const IER_ERBFI: u8 = 0x01; // Received Data Available interrupt
const IER_ETBEI: u8 = 0x02; // Transmitter Holding Register Empty interrupt

// IIR interrupt identification values
const IIR_NO_INT: u8 = 0x01;
const IIR_THRI: u8 = 0x02;
const IIR_RDI: u8 = 0x04;
const IIR_FIFO_ENABLED: u8 = 0xC0;

// LCR bits
const LCR_DLAB: u8 = 0x80;

// MCR bits
const MCR_LOOP: u8 = 0x10;

// LSR bits
const LSR_DR: u8 = 0x01; // Data Ready
const LSR_THRE: u8 = 0x20; // Transmitter Holding Register Empty
const LSR_TEMT: u8 = 0x40; // Transmitter Empty

/// Thread-safe RX/TX FIFO queues shared between [`Uart16550`] and the host UI/CLI.
#[derive(Debug, Default)]
pub struct UartShared {
    pub rx_fifo: VecDeque<u8>,
    pub tx_buffer: VecDeque<u8>,
}

impl UartShared {
    /// Enqueue input bytes from the host console into the guest's RX FIFO.
    pub fn push_rx(&mut self, data: &[u8]) {
        self.rx_fifo.extend(data.iter().copied());
    }

    /// Drain all bytes transmitted by the guest since the last drain.
    pub fn drain_tx(&mut self) -> Vec<u8> {
        self.tx_buffer.drain(..).collect()
    }

    /// Securely wipes and clears both RX and TX UART FIFOs.
    pub fn zeroize_fifos(&mut self) {
        for b in self.rx_fifo.iter_mut() {
            b.zeroize();
        }
        self.rx_fifo.clear();
        for b in self.tx_buffer.iter_mut() {
            b.zeroize();
        }
        self.tx_buffer.clear();
    }
}

impl Drop for UartShared {
    fn drop(&mut self) {
        self.zeroize_fifos();
    }
}

/// Serializable snapshot of a [`Uart16550`] device and its FIFOs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UartSnapshot {
    pub ier: u8,
    pub fcr: u8,
    pub lcr: u8,
    pub mcr: u8,
    pub msr: u8,
    pub scr: u8,
    pub dll: u8,
    pub dlm: u8,
    pub thre_irq_pending: bool,
    pub rx_fifo: Vec<u8>,
    pub tx_buffer: Vec<u8>,
}

/// NS16550A-compatible serial controller mapped at `0x1000_0000` (IRQ 10).
pub struct Uart16550 {
    ier: u8,
    fcr: u8,
    lcr: u8,
    mcr: u8,
    msr: u8,
    scr: u8,
    dll: u8,
    dlm: u8,
    thre_irq_pending: bool,
    shared: Arc<Mutex<UartShared>>,
}

impl Uart16550 {
    /// Creates a new `Uart16550` with a freshly allocated [`UartShared`] buffer pair.
    pub fn new() -> Self {
        Self::with_shared(Arc::new(Mutex::new(UartShared::default())))
    }

    /// Creates a new `Uart16550` bound to an existing shared RX/TX FIFO handle.
    pub fn with_shared(shared: Arc<Mutex<UartShared>>) -> Self {
        Self {
            ier: 0,
            fcr: 0,
            lcr: 0x03, // 8N1 default
            mcr: 0,
            msr: 0,
            scr: 0,
            dll: 0x01,
            dlm: 0x00,
            thre_irq_pending: false,
            shared,
        }
    }

    /// Returns a cloned handle to the shared RX/TX queues for async host I/O.
    pub fn shared(&self) -> Arc<Mutex<UartShared>> {
        Arc::clone(&self.shared)
    }

    /// Push input bytes into the RX FIFO.
    pub fn push_rx(&self, data: &[u8]) {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.push_rx(data);
    }

    /// Drain all transmitted bytes from the TX buffer.
    pub fn drain_tx(&self) -> Vec<u8> {
        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.drain_tx()
    }

    /// Captures a deterministic snapshot of all UART registers and FIFO contents.
    pub fn snapshot(&self) -> UartSnapshot {
        let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        UartSnapshot {
            ier: self.ier,
            fcr: self.fcr,
            lcr: self.lcr,
            mcr: self.mcr,
            msr: self.msr,
            scr: self.scr,
            dll: self.dll,
            dlm: self.dlm,
            thre_irq_pending: self.thre_irq_pending,
            rx_fifo: guard.rx_fifo.iter().copied().collect(),
            tx_buffer: guard.tx_buffer.iter().copied().collect(),
        }
    }

    /// Restores UART register and FIFO state from a previously saved snapshot.
    pub fn restore(&mut self, snap: &UartSnapshot) {
        self.ier = snap.ier;
        self.fcr = snap.fcr;
        self.lcr = snap.lcr;
        self.mcr = snap.mcr;
        self.msr = snap.msr;
        self.scr = snap.scr;
        self.dll = snap.dll;
        self.dlm = snap.dlm;
        self.thre_irq_pending = snap.thre_irq_pending;

        let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
        guard.rx_fifo = snap.rx_fifo.iter().copied().collect();
        guard.tx_buffer = snap.tx_buffer.iter().copied().collect();
    }

    #[inline]
    fn dlab(&self) -> bool {
        (self.lcr & LCR_DLAB) != 0
    }
}

impl Default for Uart16550 {
    fn default() -> Self {
        Self::new()
    }
}

impl MmioDevice for Uart16550 {
    fn name(&self) -> &str {
        "uart16550"
    }

    fn read(&mut self, offset: u64, _size: usize) -> u64 {
        let val: u8 = match offset {
            REG_RBR_THR_DLL => {
                if self.dlab() {
                    self.dll
                } else {
                    let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    guard.rx_fifo.pop_front().unwrap_or(0)
                }
            }
            REG_IER_DLM => {
                if self.dlab() {
                    self.dlm
                } else {
                    self.ier
                }
            }
            REG_IIR_FCR => {
                let fifo_bits = if (self.fcr & 0x01) != 0 {
                    IIR_FIFO_ENABLED
                } else {
                    0
                };
                let rx_ready = {
                    let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    !guard.rx_fifo.is_empty()
                };

                if (self.ier & IER_ERBFI) != 0 && rx_ready {
                    fifo_bits | IIR_RDI
                } else if (self.ier & IER_ETBEI) != 0 && self.thre_irq_pending {
                    // Reading IIR when THRE is the highest-priority pending IRQ clears it.
                    self.thre_irq_pending = false;
                    fifo_bits | IIR_THRI
                } else {
                    fifo_bits | IIR_NO_INT
                }
            }
            REG_LCR => self.lcr,
            REG_MCR => self.mcr,
            REG_LSR => {
                let rx_ready = {
                    let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    !guard.rx_fifo.is_empty()
                };
                let mut lsr = LSR_THRE | LSR_TEMT;
                if rx_ready {
                    lsr |= LSR_DR;
                }
                lsr
            }
            REG_MSR => {
                if (self.mcr & MCR_LOOP) != 0 {
                    // NS16550A loopback maps MCR[RTS, DTR, OUT1, OUT2] -> MSR[CTS, DSR, RI, DCD].
                    let mut msr = 0u8;
                    if (self.mcr & 0x02) != 0 {
                        msr |= 0x10; // CTS
                    }
                    if (self.mcr & 0x01) != 0 {
                        msr |= 0x20; // DSR
                    }
                    if (self.mcr & 0x04) != 0 {
                        msr |= 0x40; // RI
                    }
                    if (self.mcr & 0x08) != 0 {
                        msr |= 0x80; // DCD
                    }
                    msr
                } else {
                    self.msr
                }
            }
            REG_SCR => self.scr,
            _ => 0,
        };
        val as u64
    }

    fn write(&mut self, offset: u64, _size: usize, value: u64) {
        let byte = value as u8;
        match offset {
            REG_RBR_THR_DLL => {
                if self.dlab() {
                    self.dll = byte;
                } else {
                    let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    if (self.mcr & MCR_LOOP) != 0 {
                        guard.rx_fifo.push_back(byte);
                    } else {
                        guard.tx_buffer.push_back(byte);
                    }
                    // Byte is transmitted immediately -> THR is empty again.
                    self.thre_irq_pending = true;
                }
            }
            REG_IER_DLM => {
                if self.dlab() {
                    self.dlm = byte;
                } else {
                    let old_etbei = (self.ier & IER_ETBEI) != 0;
                    self.ier = byte & 0x0F;
                    let new_etbei = (self.ier & IER_ETBEI) != 0;
                    if !old_etbei && new_etbei {
                        // Real 16550A asserts THRE interrupt when ETBEI is enabled while THR is empty.
                        self.thre_irq_pending = true;
                    }
                }
            }
            REG_IIR_FCR => {
                self.fcr = byte;
                if (byte & 0x02) != 0 {
                    let mut guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
                    guard.rx_fifo.clear();
                }
            }
            REG_LCR => {
                self.lcr = byte;
            }
            REG_MCR => {
                self.mcr = byte & 0x1F;
            }
            REG_LSR => {
                // LSR is read-only.
            }
            REG_MSR => {
                // MSR is read-only.
            }
            REG_SCR => {
                self.scr = byte;
            }
            _ => {}
        }
    }

    fn irq_pending(&self) -> bool {
        let rx_pending = (self.ier & IER_ERBFI) != 0 && {
            let guard = self.shared.lock().unwrap_or_else(|e| e.into_inner());
            !guard.rx_fifo.is_empty()
        };
        let tx_pending = (self.ier & IER_ETBEI) != 0 && self.thre_irq_pending;
        rx_pending || tx_pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uart_tx_rx_and_lsr_flags() {
        let mut uart = Uart16550::new();

        // Initially LSR has THRE | TEMT, no DR.
        assert_eq!(uart.read(REG_LSR, 1), (LSR_THRE | LSR_TEMT) as u64);

        // Write TX string.
        for &b in b"hello\n" {
            uart.write(REG_RBR_THR_DLL, 1, b as u64);
        }
        assert_eq!(uart.drain_tx(), b"hello\n");
        assert!(uart.drain_tx().is_empty());

        // Push RX bytes from host side via shared handle.
        {
            let shared = uart.shared();
            shared.lock().unwrap().push_rx(b"ok");
        }
        assert_eq!(uart.read(REG_LSR, 1), (LSR_THRE | LSR_TEMT | LSR_DR) as u64);
        assert_eq!(uart.read(REG_RBR_THR_DLL, 1), b'o' as u64);
        assert_eq!(uart.read(REG_RBR_THR_DLL, 1), b'k' as u64);
        assert_eq!(uart.read(REG_LSR, 1), (LSR_THRE | LSR_TEMT) as u64);
    }

    #[test]
    fn uart_dlab_scratch_and_loopback() {
        let mut uart = Uart16550::new();

        // DLAB divisor latch access.
        uart.write(REG_LCR, 1, LCR_DLAB as u64);
        uart.write(REG_RBR_THR_DLL, 1, 0x34);
        uart.write(REG_IER_DLM, 1, 0x12);
        assert_eq!(uart.read(REG_RBR_THR_DLL, 1), 0x34);
        assert_eq!(uart.read(REG_IER_DLM, 1), 0x12);
        uart.write(REG_LCR, 1, 0x03); // clear DLAB

        // Scratch register.
        uart.write(REG_SCR, 1, 0xA5);
        assert_eq!(uart.read(REG_SCR, 1), 0xA5);

        // Loopback mode test (used by Linux 8250 autoconfig).
        uart.write(REG_MCR, 1, 0x1E);
        assert_eq!(uart.read(REG_MSR, 1) & 0xF0, 0xD0); // RTS+OUT1+OUT2 -> CTS+RI+DCD
        uart.write(REG_MCR, 1, 0x1F);
        assert_eq!(uart.read(REG_MSR, 1) & 0xF0, 0xF0);
        uart.write(REG_RBR_THR_DLL, 1, b'Z' as u64);
        assert_eq!(uart.read(REG_RBR_THR_DLL, 1), b'Z' as u64);
        assert!(uart.drain_tx().is_empty());
    }

    #[test]
    fn uart_ier_iir_interrupt_lifecycle() {
        let mut uart = Uart16550::new();
        uart.write(REG_IIR_FCR, 1, 0x01); // enable FIFO

        assert!(!uart.irq_pending());
        assert_eq!(uart.read(REG_IIR_FCR, 1), (IIR_FIFO_ENABLED | IIR_NO_INT) as u64);

        // Enable THRE interrupt -> raises IRQ immediately.
        uart.write(REG_IER_DLM, 1, IER_ETBEI as u64);
        assert!(uart.irq_pending());
        // Reading IIR reports THRE and clears pending flag.
        assert_eq!(uart.read(REG_IIR_FCR, 1), (IIR_FIFO_ENABLED | IIR_THRI) as u64);
        assert!(!uart.irq_pending());

        // Writing THR re-raises THRE interrupt.
        uart.write(REG_RBR_THR_DLL, 1, b'A' as u64);
        assert!(uart.irq_pending());
        assert_eq!(uart.read(REG_IIR_FCR, 1), (IIR_FIFO_ENABLED | IIR_THRI) as u64);
        assert!(!uart.irq_pending());

        // Enable RX interrupt + push byte -> RX takes priority over THRE.
        uart.write(REG_IER_DLM, 1, (IER_ERBFI | IER_ETBEI) as u64);
        uart.write(REG_RBR_THR_DLL, 1, b'B' as u64);
        uart.push_rx(b"x");
        assert!(uart.irq_pending());
        assert_eq!(uart.read(REG_IIR_FCR, 1), (IIR_FIFO_ENABLED | IIR_RDI) as u64);
        // Consuming RX byte drops RX IRQ, leaving THRE IRQ active.
        assert_eq!(uart.read(REG_RBR_THR_DLL, 1), b'x' as u64);
        assert!(uart.irq_pending());
        assert_eq!(uart.read(REG_IIR_FCR, 1), (IIR_FIFO_ENABLED | IIR_THRI) as u64);
        assert!(!uart.irq_pending());
    }

    #[test]
    fn uart_snapshot_and_restore_roundtrip() {
        let mut uart = Uart16550::new();
        uart.write(REG_IIR_FCR, 1, 0x01);
        uart.write(REG_IER_DLM, 1, IER_ERBFI as u64);
        uart.write(REG_SCR, 1, 0x77);
        uart.write(REG_RBR_THR_DLL, 1, b'T' as u64);
        uart.push_rx(b"rx");

        let snap = uart.snapshot();

        let mut restored = Uart16550::new();
        restored.restore(&snap);
        assert_eq!(restored.snapshot(), snap);
        assert!(restored.irq_pending());
        assert_eq!(restored.read(REG_SCR, 1), 0x77);
        assert_eq!(restored.drain_tx(), b"T");
        assert_eq!(restored.read(REG_RBR_THR_DLL, 1), b'r' as u64);
    }
}
