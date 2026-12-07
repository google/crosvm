// Copyright 2020 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

use std::arch::x86_64::__cpuid;
use std::arch::x86_64::__cpuid_count;
use std::arch::x86_64::CpuidResult;
use std::collections::BTreeMap;
use std::sync::Arc;

use acpi_tables::aml;
use acpi_tables::facs::FACS;
use acpi_tables::rsdp::RSDP;
use acpi_tables::sdt::SDT;
use arch::CpuSet;
use arch::VcpuAffinity;
use base::error;
use base::warn;
use devices::ACPIPMResource;
use devices::PciAddress;
use devices::PciInterruptPin;
use devices::PciRoot;
use sync::Mutex;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;
use zerocopy::FromBytes;
use zerocopy::Immutable;
use zerocopy::IntoBytes;
use zerocopy::KnownLayout;

pub struct AcpiDevResource {
    pub amls: Vec<u8>,
    pub pm_iobase: u64,
    pub pm: Arc<Mutex<ACPIPMResource>>,
    /// Additional system descriptor tables.
    pub sdts: Vec<SDT>,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct GenericAddress {
    _space_id: u8,
    _bit_width: u8,
    _bit_offset: u8,
    _access_width: u8,
    _address: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct LocalApic {
    _type: u8,
    _length: u8,
    _processor_id: u8,
    _apic_id: u8,
    _flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct Ioapic {
    _type: u8,
    _length: u8,
    _ioapic_id: u8,
    _reserved: u8,
    _apic_address: u32,
    _gsi_base: u32,
}

#[repr(C, packed)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct IoapicInterruptSourceOverride {
    _type: u8,
    _length: u8,
    _bus: u8,
    _source: u8,
    _gsi: u32,
    _flags: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default, FromBytes, Immutable, IntoBytes, KnownLayout)]
struct Localx2Apic {
    _type: u8,
    _length: u8,
    _reserved: u16,
    _x2apic_id: u32,
    _flags: u32,
    _processor_id: u32,
}

// Space ID for GenericAddress
const ADR_SPACE_SYSTEM_IO: u8 = 1;

const OEM_REVISION: u32 = 1;
//DSDT
const DSDT_REVISION: u8 = 6;
// FADT
const FADT_LEN: u32 = 276;
const FADT_REVISION: u8 = 6;
const FADT_MINOR_REVISION: u8 = 3;
// FADT C-state latency sentinels (ACPI 6.3 §5.2.9): > 100 disables C2, > 1000 disables C3.
const FADT_P_LVL2_LAT_UNSUPPORTED: u16 = 0x0FFF;
const FADT_P_LVL3_LAT_UNSUPPORTED: u16 = 0x0FFF;
// GenericAddress access_width encoding (ACPI 6.3 §5.2.3.2): 2 = 16-bit word access.
const GAS_ACCESS_WIDTH_WORD: u8 = 2;
// FADT flags
const FADT_POWER_BUTTON: u32 = 1 << 4;
const _FADT_SLEEP_BUTTON: u32 = 1 << 5;
const FADT_RESET_REGISTER: u32 = 1 << 10;
const FADT_LOW_POWER_S2IDLE: u32 = 1 << 21;
// FADT fields offset
const FADT_FIELD_FACS_ADDR32: usize = 36;
const FADT_FIELD_DSDT_ADDR32: usize = 40;
pub const FADT_FIELD_SCI_INTERRUPT: usize = 46;
const FADT_FIELD_SMI_COMMAND: usize = 48;
const FADT_FIELD_PM1A_EVENT_BLK_ADDR: usize = 56;
const FADT_FIELD_PM1B_EVENT_BLK_ADDR: usize = 60;
const FADT_FIELD_PM1A_CONTROL_BLK_ADDR: usize = 64;
const FADT_FIELD_PM1B_CONTROL_BLK_ADDR: usize = 68;
const FADT_FIELD_PM2_CONTROL_BLK_ADDR: usize = 72;
const FADT_FIELD_PM_TMR_BLK_ADDR: usize = 76;
const FADT_FIELD_GPE0_BLK_ADDR: usize = 80;
const FADT_FIELD_GPE1_BLK_ADDR: usize = 84;
const FADT_FIELD_PM1A_EVENT_BLK_LEN: usize = 88;
const FADT_FIELD_PM1A_CONTROL_BLK_LEN: usize = 89;
const FADT_FIELD_PM2_CONTROL_BLK_LEN: usize = 90;
const FADT_FIELD_PM_TMR_LEN: usize = 91;
const FADT_FIELD_GPE0_BLK_LEN: usize = 92;
const FADT_FIELD_GPE1_BLK_LEN: usize = 93;
const FADT_FIELD_GPE1_BASE: usize = 94;
const FADT_FIELD_P_LVL2_LAT: usize = 96;
const FADT_FIELD_P_LVL3_LAT: usize = 98;
const FADT_FIELD_RTC_DAY_ALARM: usize = 106;
const FADT_FIELD_RTC_MONTH_ALARM: usize = 107;
const FADT_FIELD_RTC_CENTURY: usize = 108;
const FADT_FIELD_FLAGS: usize = 112;
const FADT_FIELD_RESET_REGISTER: usize = 116;
const FADT_FIELD_RESET_VALUE: usize = 128;
const FADT_FIELD_MINOR_REVISION: usize = 131;
const FADT_FIELD_FACS_ADDR: usize = 132;
const FADT_FIELD_DSDT_ADDR: usize = 140;
const FADT_FIELD_X_PM1A_EVENT_BLK_ADDR: usize = 148;
const FADT_FIELD_X_PM1B_EVENT_BLK_ADDR: usize = 160;
const FADT_FIELD_X_PM1A_CONTROL_BLK_ADDR: usize = 172;
const FADT_FIELD_X_PM1B_CONTROL_BLK_ADDR: usize = 184;
const FADT_FIELD_X_PM2_CONTROL_BLK_ADDR: usize = 196;
const FADT_FIELD_X_PM_TMR_BLK_ADDR: usize = 208;
const FADT_FIELD_X_GPE0_BLK_ADDR: usize = 220;
const FADT_FIELD_X_GPE1_BLK_ADDR: usize = 232;
const FADT_FIELD_HYPERVISOR_ID: usize = 268;
// MADT
const MADT_LEN: u32 = 44;
const MADT_REVISION: u8 = 5;
// MADT fields offset
const MADT_FIELD_LAPIC_ADDR: usize = 36;
const MADT_FIELD_FLAGS: usize = 40;
// MADT flags
const MADT_FLAG_PCAT_COMPAT: u32 = 1 << 0;
// MADT structure offsets
const MADT_STRUCTURE_TYPE: usize = 0;
const MADT_STRUCTURE_LEN: usize = 1;
// MADT types
const MADT_TYPE_LOCAL_APIC: u8 = 0;
const MADT_TYPE_IO_APIC: u8 = 1;
const MADT_TYPE_INTERRUPT_SOURCE_OVERRIDE: u8 = 2;
const MADT_TYPE_LOCAL_X2APIC: u8 = 9;
// MADT flags
const MADT_ENABLED: u32 = 1;
const MADT_INT_POLARITY_ACTIVE_LOW: u16 = 0b11;
const MADT_INT_TRIGGER_LEVEL: u16 = 0b11 << 2;
// MADT compatibility
const MADT_MIN_LOCAL_APIC_ID: u32 = 255;
// XSDT
const XSDT_REVISION: u8 = 1;

const CPUID_LEAF0_EBX_CPUID_SHIFT: u32 = 24; // Offset of initial apic id.

// MCFG
const MCFG_LEN: u32 = 60;
const MCFG_REVISION: u8 = 1;
const MCFG_FIELD_BASE_ADDRESS: usize = 44;
const MCFG_FIELD_START_BUS_NUMBER: usize = 54;
const MCFG_FIELD_END_BUS_NUMBER: usize = 55;

const SSDT_REVISION: u8 = 2;
pub fn create_customize_ssdt(
    pci_root: Arc<Mutex<PciRoot>>,
    amls: BTreeMap<PciAddress, Vec<u8>>,
) -> Option<SDT> {
    if amls.is_empty() {
        return None;
    }

    let mut ssdt = SDT::new(
        *b"SSDT",
        acpi_tables::HEADER_LEN,
        SSDT_REVISION,
        *b"CROSVM",
        *b"CROSVMDT",
        OEM_REVISION,
    );

    for (address, children) in amls {
        if let Some(path) = pci_root.lock().acpi_path(&address) {
            ssdt.append_slice(&aml::Scope::raw((*path).into(), children));
        }
    }

    Some(ssdt)
}

fn create_dsdt_table(amls: &[u8]) -> SDT {
    let mut dsdt = SDT::new(
        *b"DSDT",
        acpi_tables::HEADER_LEN,
        DSDT_REVISION,
        *b"CROSVM",
        *b"CROSVMDT",
        OEM_REVISION,
    );

    if !amls.is_empty() {
        dsdt.append_slice(amls);
    }

    dsdt
}

fn create_facp_table(sci_irq: u16, force_s2idle: bool) -> SDT {
    let mut facp = SDT::new(
        *b"FACP",
        FADT_LEN,
        FADT_REVISION,
        *b"CROSVM",
        *b"CROSVMDT",
        OEM_REVISION,
    );

    let mut fadt_flags: u32 = 0;

    if force_s2idle {
        fadt_flags |= FADT_LOW_POWER_S2IDLE;
    }

    facp.write(FADT_FIELD_FLAGS, fadt_flags);

    // SCI Interrupt
    facp.write(FADT_FIELD_SCI_INTERRUPT, sci_irq);

    facp.write(FADT_FIELD_MINOR_REVISION, FADT_MINOR_REVISION); // FADT minor version
    facp.write(FADT_FIELD_HYPERVISOR_ID, *b"CROSVM"); // Hypervisor Vendor Identity

    facp.write::<u8>(FADT_FIELD_RTC_CENTURY, devices::cmos::RTC_REG_CENTURY);
    facp.write::<u8>(FADT_FIELD_RTC_DAY_ALARM, devices::cmos::RTC_REG_ALARM_DAY);
    facp.write::<u8>(
        FADT_FIELD_RTC_MONTH_ALARM,
        devices::cmos::RTC_REG_ALARM_MONTH,
    );

    facp
}

// Write virtualized FADT fields
fn write_facp_overrides(
    facp: &mut SDT,
    facs_offset: GuestAddress,
    dsdt_offset: GuestAddress,
    pm_iobase: u32,
    reset_port: u32,
    reset_value: u8,
) {
    let fadt_flags: u32 = facp.read(FADT_FIELD_FLAGS);
    // indicate we support FADT RESET_REG
    facp.write(FADT_FIELD_FLAGS, fadt_flags | FADT_RESET_REGISTER);

    facp.write(FADT_FIELD_SMI_COMMAND, 0u32);
    facp.write(FADT_FIELD_FACS_ADDR32, 0u32);
    facp.write(FADT_FIELD_DSDT_ADDR32, 0u32);
    facp.write(FADT_FIELD_FACS_ADDR, facs_offset.0);
    facp.write(FADT_FIELD_DSDT_ADDR, dsdt_offset.0);

    // PM1A Event Block Address
    facp.write(FADT_FIELD_PM1A_EVENT_BLK_ADDR, pm_iobase);

    // PM1B Event Block Address (not supported)
    facp.write(FADT_FIELD_PM1B_EVENT_BLK_ADDR, 0u32);

    // PM1A Control Block Address (shared with X_PM1A_CNT_BLK so legacy and extended FADT entries
    // cannot drift).
    let pm1a_cnt_addr = pm_iobase + devices::acpi::ACPIPM_RESOURCE_EVENTBLK_LEN as u32;
    facp.write(FADT_FIELD_PM1A_CONTROL_BLK_ADDR, pm1a_cnt_addr);

    // PM1B Control Block Address (not supported)
    facp.write(FADT_FIELD_PM1B_CONTROL_BLK_ADDR, 0u32);

    // PM2 Control Block Address (not supported)
    facp.write(FADT_FIELD_PM2_CONTROL_BLK_ADDR, 0u32);

    // PM Timer Control Block Address (not supported)
    facp.write(FADT_FIELD_PM_TMR_BLK_ADDR, 0u32);

    // GPE0 Block Address
    facp.write(
        FADT_FIELD_GPE0_BLK_ADDR,
        pm_iobase + devices::acpi::ACPIPM_RESOURCE_EVENTBLK_LEN as u32 + 4,
    );

    // GPE1 Block Address (not supported)
    facp.write(FADT_FIELD_GPE1_BLK_ADDR, 0u32);

    // PM1 Event Block Length
    facp.write(
        FADT_FIELD_PM1A_EVENT_BLK_LEN,
        devices::acpi::ACPIPM_RESOURCE_EVENTBLK_LEN,
    );

    // PM1 Control Block Length
    facp.write(
        FADT_FIELD_PM1A_CONTROL_BLK_LEN,
        devices::acpi::ACPIPM_RESOURCE_CONTROLBLK_LEN,
    );

    // PM2 Control Block Length (not supported)
    facp.write(FADT_FIELD_PM2_CONTROL_BLK_LEN, 0u8);

    // PM Timer Control Block Length (not supported)
    facp.write(FADT_FIELD_PM_TMR_LEN, 0u8);

    // GPE0 Block Length
    facp.write(
        FADT_FIELD_GPE0_BLK_LEN,
        devices::acpi::ACPIPM_RESOURCE_GPE0_BLK_LEN,
    );

    // GPE1 Block Length (not supported)
    facp.write(FADT_FIELD_GPE1_BLK_LEN, 0u8);

    // GPE1 Base (not supported)
    facp.write(FADT_FIELD_GPE1_BASE, 0u8);

    // P_LVL2_LAT / P_LVL3_LAT: disable legacy P_BLK C2/C3 states (> 100 / > 1000) because crosvm
    // does not emulate legacy C2/C3 ports, including for host-supplied FADTs.
    facp.write(FADT_FIELD_P_LVL2_LAT, FADT_P_LVL2_LAT_UNSUPPORTED);
    facp.write(FADT_FIELD_P_LVL3_LAT, FADT_P_LVL3_LAT_UNSUPPORTED);

    // PM1A Extended Event Block Address (matches 32-bit PM1A_EVT_BLK)
    facp.write(
        FADT_FIELD_X_PM1A_EVENT_BLK_ADDR,
        GenericAddress {
            _space_id: ADR_SPACE_SYSTEM_IO,
            _bit_width: devices::acpi::ACPIPM_RESOURCE_EVENTBLK_LEN * 8,
            _bit_offset: 0,
            _access_width: GAS_ACCESS_WIDTH_WORD,
            _address: pm_iobase.into(),
        },
    );

    // PM1B Extended Event Block Address (not supported)
    facp.write(
        FADT_FIELD_X_PM1B_EVENT_BLK_ADDR,
        GenericAddress {
            ..Default::default()
        },
    );

    // PM1A Extended Control Block Address (matches 32-bit PM1A_CNT_BLK)
    facp.write(
        FADT_FIELD_X_PM1A_CONTROL_BLK_ADDR,
        GenericAddress {
            _space_id: ADR_SPACE_SYSTEM_IO,
            _bit_width: devices::acpi::ACPIPM_RESOURCE_CONTROLBLK_LEN * 8,
            _bit_offset: 0,
            _access_width: GAS_ACCESS_WIDTH_WORD,
            _address: pm1a_cnt_addr.into(),
        },
    );

    // PM1B Extended Control Block Address (not supported)
    facp.write(
        FADT_FIELD_X_PM1B_CONTROL_BLK_ADDR,
        GenericAddress {
            ..Default::default()
        },
    );

    // PM2 Extended Control Block Address (not supported)
    facp.write(
        FADT_FIELD_X_PM2_CONTROL_BLK_ADDR,
        GenericAddress {
            ..Default::default()
        },
    );

    // PM Timer Extended Control Block Address (not supported)
    facp.write(
        FADT_FIELD_X_PM_TMR_BLK_ADDR,
        GenericAddress {
            ..Default::default()
        },
    );

    // GPE0 Extended Address (intentionally zeroed: the 64-byte GPE0 block is 512 bits, which
    // exceeds the GAS u8 bit_width field, so guests must use legacy 32-bit GPE0_BLK).
    facp.write(
        FADT_FIELD_X_GPE0_BLK_ADDR,
        GenericAddress {
            ..Default::default()
        },
    );

    // GPE1 Extended Address (not supported)
    facp.write(
        FADT_FIELD_X_GPE1_BLK_ADDR,
        GenericAddress {
            ..Default::default()
        },
    );

    // Reset register
    facp.write(
        FADT_FIELD_RESET_REGISTER,
        GenericAddress {
            _space_id: ADR_SPACE_SYSTEM_IO,
            _bit_width: 8,
            _bit_offset: 0,
            _access_width: 1,
            _address: reset_port.into(),
        },
    );
    facp.write(FADT_FIELD_RESET_VALUE, reset_value);
}

fn next_offset(offset: GuestAddress, len: u64) -> Option<GuestAddress> {
    // Enforce 64-byte allocation alignment.
    match len % 64 {
        0 => offset.checked_add(len),
        x => offset.checked_add(len.checked_add(64 - x)?),
    }
}

fn append_processor_devices(amls: &mut Vec<u8>, processor_uids: &[u32]) -> Option<()> {
    use acpi_tables::aml::Aml;

    // AML device names are fixed 4-byte segments (`CP00`..`CPFF`), so reject > 256 entries
    // (for example, a direct `VcpuAffinity::PerVcpu` caller) before `aml::Path::new` panics.
    if processor_uids.len() > usize::from(u8::MAX) + 1 {
        return None;
    }
    for (device_idx, &uid) in processor_uids.iter().enumerate() {
        let path = format!("_SB_.CP{:02X}", device_idx);
        aml::Device::new(
            path.as_str().into(),
            vec![
                &aml::Name::new("_HID".into(), &"ACPI0007"),
                &aml::Name::new("_UID".into(), &uid),
            ],
        )
        .to_aml_bytes(amls);
    }
    Some(())
}

fn sync_acpi_id_from_cpuid(
    madt: &mut SDT,
    cpus: BTreeMap<usize, CpuSet>,
    apic_ids: &mut Vec<usize>,
    processor_uids: &mut Vec<u32>,
) -> base::Result<()> {
    let cpu_set = match base::get_cpu_affinity() {
        Err(e) => {
            error!("Failed to get CPU affinity: {} when create MADT", e);
            return Err(e);
        }
        Ok(c) => c,
    };

    for (vcpu, pcpu) in cpus {
        let mut has_leafb = false;
        let mut get_apic_id = false;
        let mut apic_id: u8 = 0;

        if let Err(e) = base::set_cpu_affinity(pcpu) {
            error!("Failed to set CPU affinity: {} when create MADT", e);
            return Err(e);
        }

        // SAFETY:
        // Safe because we pass 0 and 0 for this call and the host supports the
        // `cpuid` instruction
        let mut cpuid_entry: CpuidResult = unsafe { __cpuid_count(0, 0) };

        if cpuid_entry.eax >= 0xB {
            // SAFETY:
            // Safe because we pass 0xB and 0 for this call and the host supports the
            // `cpuid` instruction
            cpuid_entry = unsafe { __cpuid_count(0xB, 0) };

            if cpuid_entry.ebx != 0 {
                // MADT compatibility: (ACPI Spec v6.4) On some legacy OSes,
                // Logical processors with APIC ID values less than 255 (whether in
                // XAPIC or X2APIC mode) must use the Processor Local APIC structure.
                if cpuid_entry.edx < MADT_MIN_LOCAL_APIC_ID {
                    apic_id = cpuid_entry.edx as u8;
                    get_apic_id = true;
                } else {
                    // (ACPI Spec v6.4) When using the X2APIC, logical processors are
                    // required to have a processor device object in the DSDT and must
                    // convey the processor’s APIC information to OSPM using the Processor
                    // Local X2APIC structure.
                    // Now vCPUs use the DSDT passthrougt from host and the same APIC ID as
                    // the physical CPUs. Both of them should meet ACPI specifications on
                    // the host.
                    has_leafb = true;

                    let x2apic = Localx2Apic {
                        _type: MADT_TYPE_LOCAL_X2APIC,
                        _length: std::mem::size_of::<Localx2Apic>() as u8,
                        _x2apic_id: cpuid_entry.edx,
                        _flags: MADT_ENABLED,
                        _processor_id: (vcpu + 1) as u32,
                        ..Default::default()
                    };
                    madt.append(x2apic);
                    apic_ids.push(cpuid_entry.edx as usize);
                    processor_uids.push(x2apic._processor_id);
                }
            }
        }

        if !has_leafb {
            if !get_apic_id {
                // SAFETY:
                // Safe because we pass 1 for this call and the host supports the
                // `cpuid` instruction
                cpuid_entry = unsafe { __cpuid(1) };
                apic_id = (cpuid_entry.ebx >> CPUID_LEAF0_EBX_CPUID_SHIFT & 0xff) as u8;
            }

            let apic = LocalApic {
                _type: MADT_TYPE_LOCAL_APIC,
                _length: std::mem::size_of::<LocalApic>() as u8,
                _processor_id: vcpu as u8,
                _apic_id: apic_id,
                _flags: MADT_ENABLED,
            };
            madt.append(apic);
            apic_ids.push(apic_id as usize);
            processor_uids.push(u32::from(apic._processor_id));
        }
    }

    if let Err(e) = base::set_cpu_affinity(cpu_set) {
        error!("Failed to reset CPU affinity: {} when create MADT", e);
        return Err(e);
    }

    Ok(())
}

/// Create ACPI tables and return the RSDP.
/// The basic tables DSDT/FACP/MADT/XSDT are constructed in this function.
/// # Arguments
///
/// * `guest_mem` - The guest memory where the tables will be stored.
/// * `num_vcpus` - Used to construct the MADT.
/// * `sci_irq` - Used to fill the FACP SCI_INTERRUPT field, which is going to be used by the ACPI
///   drivers to register sci handler.
/// * `acpi_dev_resource` - resouces needed by the ACPI devices for creating tables.
/// * `host_cpus` - The CPU affinity per CPU used to get corresponding CPUs' apic id and set these
///   apic id in MADT if `--host-cpu-topology` option is set.
/// * `apic_ids` - The apic id for vCPU will be sent to KVM by KVM_CREATE_VCPU ioctl.
/// * `pci_rqs` - PCI device to IRQ number assignments as returned by `arch::generate_pci_root()`
///   (device address, IRQ number, and PCI interrupt pin assignment).
/// * `pcie_cfg_mmio` - Base address for the pcie enhanced configuration access mechanism
/// * `max_bus` - Max bus number in MCFG table
pub fn create_acpi_tables(
    guest_mem: &GuestMemory,
    num_vcpus: u8,
    sci_irq: u32,
    reset_port: u32,
    reset_value: u8,
    acpi_dev_resource: &AcpiDevResource,
    host_cpus: Option<VcpuAffinity>,
    apic_ids: &mut Vec<usize>,
    pci_irqs: &[(PciAddress, u32, PciInterruptPin)],
    pcie_cfg_mmio: u64,
    max_bus: u8,
    force_s2idle: bool,
) -> Option<GuestAddress> {
    // RSDP is at the HI RSDP WINDOW
    let rsdp_offset = GuestAddress(super::ACPI_HI_RSDP_WINDOW_BASE);
    let facs_offset = next_offset(rsdp_offset, RSDP::len() as u64)?;
    let mut offset = next_offset(facs_offset, FACS::len() as u64)?;
    let mut dsdt_offset: Option<GuestAddress> = None;
    let mut tables: Vec<u64> = Vec::new();
    let mut facp: Option<SDT> = None;
    let mut host_madt: Option<SDT> = None;

    // User supplied System Description Tables, e.g. SSDT.
    for sdt in acpi_dev_resource.sdts.iter() {
        if sdt.is_signature(b"FACP") {
            facp = Some(sdt.clone());
            continue;
        }
        if sdt.is_signature(b"APIC") {
            host_madt = Some(sdt.clone());
            continue;
        }
        guest_mem.write_at_addr(sdt.as_slice(), offset).ok()?;
        if sdt.is_signature(b"DSDT") {
            dsdt_offset = Some(offset);
        } else {
            tables.push(offset.0);
        }
        offset = next_offset(offset, sdt.len() as u64)?;
    }

    // Build MADT first so synthesized DSDT can emit matching ACPI0007 processor devices.
    let mut madt = SDT::new(
        *b"APIC",
        MADT_LEN,
        MADT_REVISION,
        *b"CROSVM",
        *b"CROSVMDT",
        OEM_REVISION,
    );
    madt.write(
        MADT_FIELD_LAPIC_ADDR,
        super::mptable::APIC_DEFAULT_PHYS_BASE,
    );
    // Our IrqChip implementations (the KVM in-kernel irqchip and the split irqchip) expose a pair
    // of PC-compatible 8259 PICs.
    madt.write(MADT_FIELD_FLAGS, MADT_FLAG_PCAT_COMPAT);

    let mut processor_uids: Vec<u32> = Vec::new();
    match host_cpus {
        Some(VcpuAffinity::PerVcpu(cpus)) => {
            sync_acpi_id_from_cpuid(&mut madt, cpus, apic_ids, &mut processor_uids).ok()?;
        }
        _ => {
            for vcpu_id in 0..num_vcpus {
                let apic = LocalApic {
                    _type: MADT_TYPE_LOCAL_APIC,
                    _length: std::mem::size_of::<LocalApic>() as u8,
                    _processor_id: vcpu_id,
                    _apic_id: vcpu_id,
                    _flags: MADT_ENABLED,
                };
                madt.append(apic);
                apic_ids.push(vcpu_id as usize);
                processor_uids.push(vcpu_id as u32);
            }
        }
    }

    // FACS
    let facs = FACS::new();
    guest_mem.write_at_addr(facs.as_bytes(), facs_offset).ok()?;

    // DSDT
    let dsdt_offset = match dsdt_offset {
        Some(dsdt_offset) => dsdt_offset,
        None => {
            let dsdt_offset = offset;
            let mut dsdt_amls = acpi_dev_resource.amls.clone();
            append_processor_devices(&mut dsdt_amls, &processor_uids)?;
            let dsdt = create_dsdt_table(&dsdt_amls);
            guest_mem.write_at_addr(dsdt.as_slice(), offset).ok()?;
            offset = next_offset(offset, dsdt.len() as u64)?;
            dsdt_offset
        }
    };

    // FACP aka FADT
    let mut facp = facp.map_or_else(
        || create_facp_table(sci_irq as u16, force_s2idle),
        |facp| {
            let fadt_flags: u32 = facp.read(FADT_FIELD_FLAGS);
            if fadt_flags & FADT_POWER_BUTTON != 0 {
                warn!(
                    "Control Method Power Button is not supported. FADT flags = 0x{:x}",
                    fadt_flags
                );
            }
            facp
        },
    );

    write_facp_overrides(
        &mut facp,
        facs_offset,
        dsdt_offset,
        acpi_dev_resource.pm_iobase as u32,
        reset_port,
        reset_value,
    );

    guest_mem.write_at_addr(facp.as_slice(), offset).ok()?;
    tables.push(offset.0);
    offset = next_offset(offset, facp.len() as u64)?;

    // MADT IOAPIC + interrupt source overrides

    madt.append(Ioapic {
        _type: MADT_TYPE_IO_APIC,
        _length: std::mem::size_of::<Ioapic>() as u8,
        _apic_address: super::mptable::IO_APIC_DEFAULT_PHYS_BASE,
        ..Default::default()
    });

    // Add interrupt overrides for the PCI IRQs so that they are reported as level triggered, as
    // required by the PCI bus. The source and system GSI are identical, so this does not actually
    // override the mapping; we just use it to set the level-triggered flag.
    let mut unique_pci_irqs: Vec<u32> = pci_irqs.iter().map(|(_, irq_num, _)| *irq_num).collect();
    unique_pci_irqs.sort_unstable();
    unique_pci_irqs.dedup();
    for irq_num in unique_pci_irqs {
        madt.append(IoapicInterruptSourceOverride {
            _type: MADT_TYPE_INTERRUPT_SOURCE_OVERRIDE,
            _length: std::mem::size_of::<IoapicInterruptSourceOverride>() as u8,
            _bus: 0, // ISA
            _source: irq_num as u8,
            _gsi: irq_num,
            _flags: MADT_INT_POLARITY_ACTIVE_LOW | MADT_INT_TRIGGER_LEVEL,
        });
    }

    if let Some(host_madt) = host_madt {
        let mut idx = MADT_LEN as usize;
        while idx + MADT_STRUCTURE_LEN < host_madt.len() {
            let struct_type = host_madt.as_slice()[idx + MADT_STRUCTURE_TYPE];
            let struct_len = host_madt.as_slice()[idx + MADT_STRUCTURE_LEN] as usize;
            if struct_type == MADT_TYPE_INTERRUPT_SOURCE_OVERRIDE {
                if idx + struct_len <= host_madt.len() {
                    madt.append_slice(&host_madt.as_slice()[idx..(idx + struct_len)]);
                } else {
                    error!("Malformed host MADT");
                }
            }
            idx += struct_len;
        }
    }

    guest_mem.write_at_addr(madt.as_slice(), offset).ok()?;
    tables.push(offset.0);
    offset = next_offset(offset, madt.len() as u64)?;

    // MCFG
    let mut mcfg = SDT::new(
        *b"MCFG",
        MCFG_LEN,
        MCFG_REVISION,
        *b"CROSVM",
        *b"CROSVMDT",
        OEM_REVISION,
    );
    mcfg.write(MCFG_FIELD_BASE_ADDRESS, pcie_cfg_mmio);
    mcfg.write(MCFG_FIELD_START_BUS_NUMBER, 0_u8);
    mcfg.write(MCFG_FIELD_END_BUS_NUMBER, max_bus);

    guest_mem.write_at_addr(mcfg.as_slice(), offset).ok()?;
    tables.push(offset.0);
    offset = next_offset(offset, madt.len() as u64)?;

    // XSDT
    let mut xsdt = SDT::new(
        *b"XSDT",
        acpi_tables::HEADER_LEN,
        XSDT_REVISION,
        *b"CROSVM",
        *b"CROSVMDT",
        OEM_REVISION,
    );
    for table in tables {
        xsdt.append(table);
    }

    guest_mem.write_at_addr(xsdt.as_slice(), offset).ok()?;

    // RSDP
    let rsdp = RSDP::new(*b"CROSVM", offset.0);
    guest_mem.write_at_addr(rsdp.as_bytes(), rsdp_offset).ok()?;

    Some(rsdp_offset)
}

#[cfg(test)]
mod tests {
    use crate::acpi::*;

    #[test]
    fn facp_table_creation() {
        let sci_irq: u16 = 5;
        let force_s2idle = true;
        let facp = create_facp_table(sci_irq, force_s2idle);

        assert_eq!(facp.read::<u32>(FADT_FIELD_FLAGS), FADT_LOW_POWER_S2IDLE);
        assert_eq!(facp.read::<u16>(FADT_FIELD_SCI_INTERRUPT), sci_irq);
        assert_eq!(
            facp.read::<u8>(FADT_FIELD_MINOR_REVISION),
            FADT_MINOR_REVISION
        );
        assert_eq!(facp.read::<[u8; 6]>(FADT_FIELD_HYPERVISOR_ID), *b"CROSVM");
        assert_eq!(
            facp.read::<u8>(FADT_FIELD_RTC_CENTURY),
            devices::cmos::RTC_REG_CENTURY
        );
        assert_eq!(
            facp.read::<u8>(FADT_FIELD_RTC_DAY_ALARM),
            devices::cmos::RTC_REG_ALARM_DAY
        );
        assert_eq!(
            facp.read::<u8>(FADT_FIELD_RTC_MONTH_ALARM),
            devices::cmos::RTC_REG_ALARM_MONTH
        );
    }

    #[test]
    fn facp_overrides_populate_x_pm1a_blocks() {
        let mut facp = create_facp_table(9, false);
        let pm_iobase: u32 = 0x600;
        write_facp_overrides(
            &mut facp,
            GuestAddress(0xe0040),
            GuestAddress(0xe0080),
            pm_iobase,
            0xcf9,
            6,
        );

        // Concrete values pin the emitted FADT layout: a 4-byte PM1a event block and a 2-byte
        // PM1a control block 4 bytes above it, both with 16-bit (2) GAS access width.
        let x_evt: GenericAddress = facp.read(FADT_FIELD_X_PM1A_EVENT_BLK_ADDR);
        assert_eq!(x_evt._space_id, ADR_SPACE_SYSTEM_IO);
        assert_eq!(x_evt._bit_width, 32);
        assert_eq!(x_evt._bit_offset, 0);
        assert_eq!(x_evt._access_width, 2);
        assert_eq!({ x_evt._address }, u64::from(pm_iobase));
        assert_eq!(facp.read::<u32>(FADT_FIELD_PM1A_EVENT_BLK_ADDR), pm_iobase);

        let x_cnt: GenericAddress = facp.read(FADT_FIELD_X_PM1A_CONTROL_BLK_ADDR);
        assert_eq!(x_cnt._space_id, ADR_SPACE_SYSTEM_IO);
        assert_eq!(x_cnt._bit_width, 16);
        assert_eq!(x_cnt._bit_offset, 0);
        assert_eq!(x_cnt._access_width, 2);
        assert_eq!({ x_cnt._address }, u64::from(pm_iobase + 4));
        assert_eq!(
            facp.read::<u32>(FADT_FIELD_PM1A_CONTROL_BLK_ADDR),
            pm_iobase + 4
        );

        // X_GPE0_BLK stays zeroed: the 64-byte GPE0 block does not fit a GAS u8 bit width.
        let x_gpe0: GenericAddress = facp.read(FADT_FIELD_X_GPE0_BLK_ADDR);
        assert_eq!(x_gpe0.as_bytes(), GenericAddress::default().as_bytes());

        // Legacy C2/C3 latencies are forced above 100 / 1000 on both synthesized and
        // host-supplied (including 116-byte ACPI 1.0) FADTs.
        let p_lvl2_lat = facp.read::<u16>(FADT_FIELD_P_LVL2_LAT);
        let p_lvl3_lat = facp.read::<u16>(FADT_FIELD_P_LVL3_LAT);
        assert_eq!(p_lvl2_lat, 0x0FFF);
        assert!(p_lvl2_lat > 100);
        assert_eq!(p_lvl3_lat, 0x0FFF);
        assert!(p_lvl3_lat > 1000);

        let mut host_facp = SDT::new(*b"FACP", 116, 1, *b"HOSTID", *b"HOSTFADT", 1);
        host_facp.write(FADT_FIELD_P_LVL2_LAT, 10u16);
        host_facp.write(FADT_FIELD_P_LVL3_LAT, 100u16);
        write_facp_overrides(
            &mut host_facp,
            GuestAddress(0xe0040),
            GuestAddress(0xe0080),
            pm_iobase,
            0xcf9,
            6,
        );
        assert_eq!(host_facp.read::<u16>(FADT_FIELD_P_LVL2_LAT), 0x0FFF);
        assert_eq!(host_facp.read::<u16>(FADT_FIELD_P_LVL3_LAT), 0x0FFF);
        assert_eq!(
            host_facp
                .as_slice()
                .iter()
                .fold(0u8, |acc, &b| acc.wrapping_add(b)),
            0
        );
    }

    fn expected_processor_device_aml(device_idx: u8, uid_bytes: &[u8]) -> Vec<u8> {
        let mut body = Vec::new();
        // DualNamePrefix `_SB_` `CPxx`
        body.push(0x2E);
        body.extend_from_slice(b"_SB_");
        body.extend_from_slice(format!("CP{:02X}", device_idx).as_bytes());
        // NameOp `_HID` StringPrefix "ACPI0007\0"
        body.push(0x08);
        body.extend_from_slice(b"_HID");
        body.push(0x0D);
        body.extend_from_slice(b"ACPI0007\0");
        // NameOp `_UID` <encoded integer>
        body.push(0x08);
        body.extend_from_slice(b"_UID");
        body.extend_from_slice(uid_bytes);

        let pkg_len = u8::try_from(body.len() + 1).expect("single-byte PkgLength");
        assert!(pkg_len <= 0x3F);
        let mut out = vec![0x5B, 0x82, pkg_len];
        out.extend_from_slice(&body);
        out
    }

    #[test]
    fn append_processor_devices_emits_acpi0007_for_each_uid() {
        let mut amls = Vec::new();
        // Exercise ZeroOp, OneOp, BytePrefix, WordPrefix, and DWordPrefix `_UID` encodings.
        append_processor_devices(&mut amls, &[0, 1, 2, 0x123, 0x0001_0203])
            .expect("5 processor devices fit in CP00..CPFF");
        let dsdt = create_dsdt_table(&amls);
        let bytes = dsdt.as_slice();
        assert_eq!(bytes.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)), 0);

        let mut expected = Vec::new();
        for (idx, uid_bytes) in [
            (0u8, &[0x00u8][..]),
            (1, &[0x01][..]),
            (2, &[0x0A, 0x02][..]),
            (3, &[0x0B, 0x23, 0x01][..]),
            (4, &[0x0C, 0x03, 0x02, 0x01, 0x00][..]),
        ] {
            expected.extend_from_slice(&expected_processor_device_aml(idx, uid_bytes));
        }
        assert_eq!(
            &bytes[acpi_tables::HEADER_LEN as usize..],
            expected.as_slice()
        );

        // 256 entries (CP00..CPFF) succeed; 257 entries return None without mutating `amls`.
        let mut max_amls = Vec::new();
        let uids_256: Vec<u32> = (0..256).collect();
        assert_eq!(append_processor_devices(&mut max_amls, &uids_256), Some(()));
        assert!(max_amls.ends_with(&expected_processor_device_aml(0xFF, &[0x0A, 0xFF])));

        let mut over_amls = Vec::new();
        let uids_257: Vec<u32> = (0..257).collect();
        assert_eq!(append_processor_devices(&mut over_amls, &uids_257), None);
        assert!(over_amls.is_empty());
    }

    #[test]
    fn create_acpi_tables_synthesizes_fadt_and_dsdt_processors_and_respects_host_dsdt() {
        use base::Tube;
        use devices::IrqLevelEvent;

        let make_pm = || {
            let (suspend_send, _suspend_recv) = Tube::directional_pair().unwrap();
            let (exit_send, _exit_recv) = Tube::directional_pair().unwrap();
            Arc::new(Mutex::new(ACPIPMResource::new(
                IrqLevelEvent::new().unwrap(),
                Arc::new(Mutex::new(suspend_send)),
                exit_send,
            )))
        };
        let read_sdt = |m: &GuestMemory, addr: u64| -> Vec<u8> {
            let mut hdr = [0u8; 36];
            m.read_exact_at_addr(&mut hdr, GuestAddress(addr)).unwrap();
            let len = u32::from_le_bytes(hdr[4..8].try_into().unwrap()) as usize;
            let mut buf = vec![0u8; len];
            m.read_exact_at_addr(&mut buf, GuestAddress(addr)).unwrap();
            buf
        };
        let read_fadt_dsdt_and_madt_uids =
            |m: &GuestMemory, rsdp_addr: GuestAddress| -> (Vec<u8>, Vec<u8>, Vec<u32>) {
                let mut rsdp_bytes = [0u8; 36];
                m.read_exact_at_addr(&mut rsdp_bytes, rsdp_addr).unwrap();
                let xsdt = read_sdt(
                    m,
                    u64::from_le_bytes(rsdp_bytes[24..32].try_into().unwrap()),
                );
                assert_eq!(&xsdt[0..4], b"XSDT");
                let mut facp = None;
                let mut madt = None;
                for chunk in xsdt[36..].chunks_exact(8) {
                    let tbl = read_sdt(m, u64::from_le_bytes(chunk.try_into().unwrap()));
                    if &tbl[0..4] == b"FACP" {
                        facp = Some(tbl);
                    } else if &tbl[0..4] == b"APIC" {
                        madt = Some(tbl);
                    }
                }
                let facp = facp.expect("FACP missing from XSDT");
                let dsdt_addr = u64::from_le_bytes(
                    facp[FADT_FIELD_DSDT_ADDR..FADT_FIELD_DSDT_ADDR + 8]
                        .try_into()
                        .unwrap(),
                );
                let dsdt = read_sdt(m, dsdt_addr);
                let madt = madt.expect("APIC (MADT) missing from XSDT");
                assert_eq!(madt.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
                let mut uids = Vec::new();
                let mut pos = MADT_LEN as usize;
                while pos < madt.len() {
                    let entry_type = madt[pos + MADT_STRUCTURE_TYPE];
                    let entry_len = madt[pos + MADT_STRUCTURE_LEN] as usize;
                    assert!(entry_len >= 2 && pos + entry_len <= madt.len());
                    if entry_type == MADT_TYPE_LOCAL_APIC {
                        let lapic = LocalApic::read_from_bytes(&madt[pos..pos + entry_len])
                            .expect("valid LocalApic");
                        uids.push(u32::from(lapic._processor_id));
                    } else if entry_type == MADT_TYPE_LOCAL_X2APIC {
                        let x2apic = Localx2Apic::read_from_bytes(&madt[pos..pos + entry_len])
                            .expect("valid Localx2Apic");
                        uids.push(x2apic._processor_id);
                    }
                    pos += entry_len;
                }
                (facp, dsdt, uids)
            };

        // 1. Synthesized DSDT path: verifies FADT + MADT + DSDT ACPI0007 devices in GuestMemory.
        let mem = GuestMemory::new(&[(GuestAddress(0), 2 * 1024 * 1024)]).unwrap();
        let res = AcpiDevResource {
            amls: Vec::new(),
            pm_iobase: 0x600,
            pm: make_pm(),
            sdts: Vec::new(),
        };
        let mut apic_ids = Vec::new();
        let rsdp_addr = create_acpi_tables(
            &mem,
            2,
            9,
            0xcf9,
            6,
            &res,
            None,
            &mut apic_ids,
            &[],
            0xf400_0000,
            0x3f,
            false,
        )
        .expect("create_acpi_tables should succeed");
        assert_eq!(apic_ids, vec![0, 1]);

        let (facp, dsdt, madt_uids) = read_fadt_dsdt_and_madt_uids(&mem, rsdp_addr);
        assert_eq!(facp.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
        let x_cnt = u64::from_le_bytes(
            facp[FADT_FIELD_X_PM1A_CONTROL_BLK_ADDR + 4..FADT_FIELD_X_PM1A_CONTROL_BLK_ADDR + 12]
                .try_into()
                .unwrap(),
        );
        assert_eq!(x_cnt, 0x604);
        assert_eq!(&dsdt[0..4], b"DSDT");
        assert_eq!(dsdt.iter().fold(0u8, |a, &b| a.wrapping_add(b)), 0);
        assert_eq!(madt_uids, vec![0, 1]);
        let mut expected_dsdt_body = Vec::new();
        for (idx, uid) in madt_uids.iter().enumerate() {
            expected_dsdt_body
                .extend_from_slice(&expected_processor_device_aml(idx as u8, &[*uid as u8]));
        }
        assert_eq!(
            &dsdt[acpi_tables::HEADER_LEN as usize..],
            expected_dsdt_body.as_slice()
        );

        // 2. Host DSDT passthrough path: preserves supplied DSDT without injecting CPxx devices.
        let host_dsdt = SDT::new(
            *b"DSDT",
            acpi_tables::HEADER_LEN,
            DSDT_REVISION,
            *b"HOSTID",
            *b"HOSTDSDT",
            1,
        );
        let res_host = AcpiDevResource {
            amls: Vec::new(),
            pm_iobase: 0x600,
            pm: make_pm(),
            sdts: vec![host_dsdt.clone()],
        };
        let mut apic_ids_host = Vec::new();
        let mem2 = GuestMemory::new(&[(GuestAddress(0), 2 * 1024 * 1024)]).unwrap();
        let rsdp_addr_host = create_acpi_tables(
            &mem2,
            2,
            9,
            0xcf9,
            6,
            &res_host,
            None,
            &mut apic_ids_host,
            &[],
            0xf400_0000,
            0x3f,
            false,
        )
        .expect("create_acpi_tables with host DSDT should succeed");
        let (_, host_dsdt_read, _) = read_fadt_dsdt_and_madt_uids(&mem2, rsdp_addr_host);
        assert_eq!(host_dsdt_read, host_dsdt.as_slice());
        assert_eq!(
            host_dsdt_read
                .windows(8)
                .filter(|w| *w == b"ACPI0007")
                .count(),
            0
        );
    }
}
