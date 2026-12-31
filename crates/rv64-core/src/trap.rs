//! RISC-V synchronous exceptions and asynchronous interrupts.

/// RISC-V trap cause (either a synchronous exception or an asynchronous interrupt).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trap {
    // Synchronous exceptions (mcause/scause MSB = 0)
    InstructionAddressMisaligned(u64),
    InstructionAccessFault(u64),
    IllegalInstruction(u64),
    Breakpoint(u64),
    LoadAddressMisaligned(u64),
    LoadAccessFault(u64),
    StoreAmoAddressMisaligned(u64),
    StoreAmoAccessFault(u64),
    EnvironmentCallFromU,
    EnvironmentCallFromS,
    EnvironmentCallFromM,
    InstructionPageFault(u64),
    LoadPageFault(u64),
    StoreAmoPageFault(u64),

    // Asynchronous interrupts (mcause/scause MSB = 1)
    SupervisorSoftwareInterrupt,
    MachineSoftwareInterrupt,
    SupervisorTimerInterrupt,
    MachineTimerInterrupt,
    SupervisorExternalInterrupt,
    MachineExternalInterrupt,
}

impl Trap {
    /// Returns true if this trap is an asynchronous interrupt.
    #[inline]
    pub const fn is_interrupt(self) -> bool {
        matches!(
            self,
            Self::SupervisorSoftwareInterrupt
                | Self::MachineSoftwareInterrupt
                | Self::SupervisorTimerInterrupt
                | Self::MachineTimerInterrupt
                | Self::SupervisorExternalInterrupt
                | Self::MachineExternalInterrupt
        )
    }

    /// Returns the numeric exception/interrupt code (bits [62:0] of mcause/scause).
    #[inline]
    pub const fn exception_code(self) -> u64 {
        match self {
            Self::InstructionAddressMisaligned(_) => 0,
            Self::InstructionAccessFault(_) => 1,
            Self::IllegalInstruction(_) => 2,
            Self::Breakpoint(_) => 3,
            Self::LoadAddressMisaligned(_) => 4,
            Self::LoadAccessFault(_) => 5,
            Self::StoreAmoAddressMisaligned(_) => 6,
            Self::StoreAmoAccessFault(_) => 7,
            Self::EnvironmentCallFromU => 8,
            Self::EnvironmentCallFromS => 9,
            Self::EnvironmentCallFromM => 11,
            Self::InstructionPageFault(_) => 12,
            Self::LoadPageFault(_) => 13,
            Self::StoreAmoPageFault(_) => 15,

            Self::SupervisorSoftwareInterrupt => 1,
            Self::MachineSoftwareInterrupt => 3,
            Self::SupervisorTimerInterrupt => 5,
            Self::MachineTimerInterrupt => 7,
            Self::SupervisorExternalInterrupt => 9,
            Self::MachineExternalInterrupt => 11,
        }
    }

    /// Returns the full RV64 `mcause`/`scause` register value.
    #[inline]
    pub const fn cause(self) -> u64 {
        if self.is_interrupt() {
            (1u64 << 63) | self.exception_code()
        } else {
            self.exception_code()
        }
    }

    /// Returns the `mtval`/`stval` trap value.
    #[inline]
    pub const fn tval(self) -> u64 {
        match self {
            Self::InstructionAddressMisaligned(v)
            | Self::InstructionAccessFault(v)
            | Self::IllegalInstruction(v)
            | Self::Breakpoint(v)
            | Self::LoadAddressMisaligned(v)
            | Self::LoadAccessFault(v)
            | Self::StoreAmoAddressMisaligned(v)
            | Self::StoreAmoAccessFault(v)
            | Self::InstructionPageFault(v)
            | Self::LoadPageFault(v)
            | Self::StoreAmoPageFault(v) => v,

            Self::EnvironmentCallFromU
            | Self::EnvironmentCallFromS
            | Self::EnvironmentCallFromM
            | Self::SupervisorSoftwareInterrupt
            | Self::MachineSoftwareInterrupt
            | Self::SupervisorTimerInterrupt
            | Self::MachineTimerInterrupt
            | Self::SupervisorExternalInterrupt
            | Self::MachineExternalInterrupt => 0,
        }
    }
}
