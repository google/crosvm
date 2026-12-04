// Copyright 2022 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::__cpuid;
#[cfg(target_arch = "x86_64")]
use std::arch::x86_64::__cpuid_count;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::str::FromStr;

use arch::set_default_serial_parameters;
use arch::CpuSet;
use arch::DevicePowerManagerConfig;
use arch::FdtPosition;
#[cfg(all(target_os = "android", target_arch = "aarch64"))]
use arch::FfaConfig;
#[cfg(target_arch = "aarch64")]
use arch::MteConfig;
use arch::PciConfig;
use arch::Pstore;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use arch::SmbiosOptions;
#[cfg(target_arch = "aarch64")]
use arch::SveConfig;
use arch::VcpuAffinity;
use base::debug;
use base::pagesize;
use cros_async::ExecutorKind;
#[cfg(all(windows, feature = "audio"))]
use device_virtio_snd::vhost_user::sys::windows::SndSplitConfig;
use devices::serial_device::SerialHardware;
use devices::serial_device::SerialParameters;
use devices::serial_device::SerialType;
use devices::serial_device::VirtioConsolePortParameters;
#[cfg(any(feature = "video-decoder", feature = "video-encoder"))]
use devices::virtio::device_constants::video::VideoDeviceConfig;
#[cfg(feature = "gpu")]
use devices::virtio::gpu::GpuParameters;
#[cfg(all(windows, feature = "gpu"))]
use devices::virtio::vhost_user_backend::gpu::sys::windows::GpuBackendConfig;
#[cfg(all(windows, feature = "gpu"))]
use devices::virtio::vhost_user_backend::gpu::sys::windows::GpuVmmConfig;
#[cfg(all(windows, feature = "gpu"))]
use devices::virtio::vhost_user_backend::gpu::sys::windows::InputEventSplitConfig;
#[cfg(all(windows, feature = "gpu"))]
use devices::virtio::vhost_user_backend::gpu::sys::windows::WindowProcedureThreadSplitConfig;
use devices::virtio::DeviceType;
use devices::FwCfgParameters;
use devices::PciAddress;
use devices::PflashParameters;
use devices::StubPciParameters;
#[cfg(target_arch = "x86_64")]
use hypervisor::CpuHybridType;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
use hypervisor::NestedMode;
use hypervisor::ProtectionType;
#[cfg(target_arch = "aarch64")]
pub use hypervisor::ToggleMode;
use jail::JailConfig;
use resources::AddressRange;
use serde::Deserialize;
use serde::Serialize;
use serde_keyvalue::FromKeyValues;
use vm_control::BatteryType;
use vm_memory::FileBackedMappingParameters;
#[cfg(target_arch = "x86_64")]
use x86_64::check_host_hybrid_support;
#[cfg(target_arch = "x86_64")]
use x86_64::CpuIdCall;

use super::any_device_module::AnyVirtioDeviceModule;
pub(crate) use super::sys::HypervisorKind;

cfg_if::cfg_if! {
    if #[cfg(any(target_os = "android", target_os = "linux"))] {
        #[cfg(feature = "gpu")]
        use base::RawDescriptor;

        #[cfg(feature = "gpu")]
        use crate::crosvm::sys::GpuRenderServerParameters;

        #[cfg(target_arch = "aarch64")]
        static VHOST_SCMI_PATH: &str = "/dev/vhost-scmi";
    } else if #[cfg(windows)] {
        use base::{Event, Tube};
    }
}

// by default, if enabled, the balloon WS features will use 4 bins.
#[cfg(feature = "balloon")]
const VIRTIO_BALLOON_WS_DEFAULT_NUM_BINS: u8 = 4;

/// Indicates the location and kind of executable kernel for a VM.
#[allow(dead_code)]
#[derive(Debug, Serialize, Deserialize)]
pub enum Executable {
    /// An executable intended to be run as a BIOS directly.
    Bios(PathBuf),
    /// A elf linux kernel, loaded and executed by crosvm.
    Kernel(PathBuf),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum IrqChipKind {
    /// All interrupt controllers are emulated in the kernel.
    #[serde(rename_all = "kebab-case")]
    Kernel {
        /// Whether to setup a virtual ITS controller (for MSI interrupt support) if the hypervisor
        /// supports it. Will eventually be enabled by default.
        #[cfg(target_arch = "aarch64")]
        #[serde(default)]
        allow_vgic_its: bool,
    },
    /// APIC is emulated in the kernel.  All other interrupt controllers are in userspace.
    Split,
    /// All interrupt controllers are emulated in userspace.
    Userspace,
}

impl Default for IrqChipKind {
    fn default() -> Self {
        IrqChipKind::Kernel {
            #[cfg(target_arch = "aarch64")]
            allow_vgic_its: false,
        }
    }
}

/// The core types in hybrid architecture.
#[cfg(target_arch = "x86_64")]
#[derive(Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct CpuCoreType {
    /// Intel Atom.
    pub atom: CpuSet,
    /// Intel Core.
    pub core: CpuSet,
}

#[derive(Debug, Default, PartialEq, Eq, Deserialize, Serialize, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct CpuOptions {
    /// Number of CPU cores.
    #[serde(default)]
    pub num_cores: Option<usize>,
    /// Vector of CPU ids to be grouped into the same cluster.
    #[serde(default)]
    pub clusters: Vec<CpuSet>,
    /// Core Type of CPUs.
    #[cfg(target_arch = "x86_64")]
    pub core_types: Option<CpuCoreType>,
    /// Select which CPU to boot from.
    #[serde(default)]
    pub boot_cpu: Option<usize>,
    /// Vector of CPU ids to be grouped into the same freq domain.
    #[serde(default)]
    pub freq_domains: Vec<CpuSet>,
    /// Memory Tagging Extension.
    #[cfg(target_arch = "aarch64")]
    pub mte: Option<MteConfig>,
    /// Scalable Vector Extension.
    #[cfg(target_arch = "aarch64")]
    pub sve: Option<SveConfig>,
}

/// Nested virtualization configuration.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct NestedConfig {
    /// Nested virtualization exposure policy.
    #[serde(default)]
    pub mode: NestedMode,
}

/// Device tree overlay configuration.
#[derive(Debug, Default, Serialize, Deserialize, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct DtboOption {
    /// Overlay file to apply to the base device tree.
    pub path: PathBuf,
    /// Labels of nodes to include in the final device tree.
    #[serde(default)]
    pub select_symbols: Option<Vec<String>>,
    /// Whether to only apply device tree nodes which belong to a VFIO device.
    #[serde(default)]
    pub filter: bool,
}

#[derive(Debug, Default, Deserialize, Serialize, FromKeyValues, PartialEq, Eq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct MemOptions {
    /// Amount of guest memory in MiB.
    #[serde(default)]
    pub size: Option<u64>,
}

#[derive(Serialize, Deserialize, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct VhostUserFrontendOption {
    /// Device type
    #[serde(rename = "type")]
    pub type_: devices::virtio::DeviceType,

    /// Path to the vhost-user backend socket to connect to
    pub socket: PathBuf,

    /// Maximum number of entries per queue (default: 32768)
    pub max_queue_size: Option<u16>,

    /// Preferred PCI address
    pub pci_address: Option<PciAddress>,

    /// Use a single prepared hypervisor mapping for GPU blob resources.
    #[serde(default)]
    pub fixed_blob_mapping: bool,
}

pub const DEFAULT_TOUCH_DEVICE_HEIGHT: u32 = 1024;
pub const DEFAULT_TOUCH_DEVICE_WIDTH: u32 = 1280;

#[derive(Serialize, Deserialize, Debug, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct TouchDeviceOption {
    pub path: PathBuf,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub name: Option<String>,
}

/// Try to parse a colon-separated touch device option.
///
/// The expected format is "PATH:WIDTH:HEIGHT:NAME", with all fields except PATH being optional.
fn parse_touch_device_option_legacy(s: &str) -> Option<TouchDeviceOption> {
    let mut it = s.split(':');
    let path = PathBuf::from(it.next()?.to_owned());
    let width = if let Some(width) = it.next() {
        Some(width.trim().parse().ok()?)
    } else {
        None
    };
    let height = if let Some(height) = it.next() {
        Some(height.trim().parse().ok()?)
    } else {
        None
    };
    let name = it.next().map(|name| name.trim().to_string());
    if it.next().is_some() {
        return None;
    }

    Some(TouchDeviceOption {
        path,
        width,
        height,
        name,
    })
}

/// Parse virtio-input touch device options from a string.
///
/// This function only exists to enable the use of the deprecated colon-separated form
/// ("PATH:WIDTH:HEIGHT:NAME"); once the deprecation period is over, this function should be removed
/// in favor of using the derived `FromKeyValues` function directly.
pub fn parse_touch_device_option(s: &str) -> Result<TouchDeviceOption, String> {
    if s.contains(':') {
        if let Some(touch_spec) = parse_touch_device_option_legacy(s) {
            log::warn!(
                "colon-separated touch device options are deprecated; \
                please use --input instead"
            );
            return Ok(touch_spec);
        }
    }

    from_key_values::<TouchDeviceOption>(s)
}

/// virtio-input device configuration
#[derive(Serialize, Deserialize, Debug, FromKeyValues, Eq, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub enum InputDeviceOption {
    Evdev {
        path: PathBuf,
    },
    Keyboard {
        path: PathBuf,
    },
    Mouse {
        path: PathBuf,
    },
    MultiTouch {
        path: PathBuf,
        width: Option<u32>,
        height: Option<u32>,
        name: Option<String>,
    },
    Rotary {
        path: PathBuf,
    },
    SingleTouch {
        path: PathBuf,
        width: Option<u32>,
        height: Option<u32>,
        name: Option<String>,
    },
    Switches {
        path: PathBuf,
    },
    Trackpad {
        path: PathBuf,
        width: Option<u32>,
        height: Option<u32>,
        name: Option<String>,
    },
    MultiTouchTrackpad {
        path: PathBuf,
        width: Option<u32>,
        height: Option<u32>,
        name: Option<String>,
    },
    #[serde(rename_all = "kebab-case")]
    Custom {
        path: PathBuf,
        config_path: PathBuf,
    },
}

fn parse_hex_or_decimal(maybe_hex_string: &str) -> Result<u64, String> {
    // Parse string starting with 0x as hex and others as numbers.
    if let Some(hex_string) = maybe_hex_string.strip_prefix("0x") {
        u64::from_str_radix(hex_string, 16)
    } else if let Some(hex_string) = maybe_hex_string.strip_prefix("0X") {
        u64::from_str_radix(hex_string, 16)
    } else {
        u64::from_str(maybe_hex_string)
    }
    .map_err(|e| format!("invalid numeric value {maybe_hex_string}: {e}"))
}

pub fn parse_mmio_address_range(s: &str) -> Result<Vec<AddressRange>, String> {
    s.split(',')
        .map(|s| {
            let r: Vec<&str> = s.split('-').collect();
            if r.len() != 2 {
                return Err(invalid_value_err(s, "invalid range"));
            }
            let parse = |s: &str| -> Result<u64, String> {
                match parse_hex_or_decimal(s) {
                    Ok(v) => Ok(v),
                    Err(_) => Err(invalid_value_err(s, "expected u64 value")),
                }
            };
            Ok(AddressRange {
                start: parse(r[0])?,
                end: parse(r[1])?,
            })
        })
        .collect()
}

pub fn validate_serial_parameters(params: &SerialParameters) -> Result<(), String> {
    if params.stdin && params.input.is_some() {
        return Err("Cannot specify both stdin and input options".to_string());
    }
    if params.num < 1 {
        return Err(invalid_value_err(
            params.num.to_string(),
            "Serial port num must be at least 1",
        ));
    }

    if params.hardware == SerialHardware::Serial && params.num > 4 {
        return Err(invalid_value_err(
            format!("{}", params.num),
            "Serial port num must be 4 or less",
        ));
    }

    if params.pci_address.is_some() && params.hardware != SerialHardware::VirtioConsole {
        return Err(invalid_value_err(
            params.pci_address.unwrap().to_string(),
            "Providing serial PCI address is only supported for virtio-console hardware type",
        ));
    }

    if params.multiport && params.hardware != SerialHardware::VirtioConsole {
        return Err(invalid_value_err(
            "multiport=true",
            "multiport is only supported for virtio-console hardware type",
        ));
    }

    if let Some(max_ports) = params.max_ports {
        if !params.multiport {
            return Err(invalid_value_err(
                max_ports.to_string(),
                "max-ports requires multiport",
            ));
        }
        if !(1..=device_virtio_console::MAX_MULTIPORT_PORTS).contains(&max_ports) {
            return Err(invalid_value_err(
                max_ports.to_string(),
                format!(
                    "max-ports must be between 1 and {}",
                    device_virtio_console::MAX_MULTIPORT_PORTS
                ),
            ));
        }
    }

    // A multiport `--serial` only describes the device. Its ports are set with
    // `--virtio-console-port`.
    #[cfg(unix)]
    let input_unix_stream = params.input_unix_stream;
    #[cfg(not(unix))]
    let input_unix_stream = false;
    if params.multiport
        && (params.type_ != SerialType::default()
            || params.path.is_some()
            || params.input.is_some()
            || input_unix_stream
            || params.name.is_some()
            || params.console
            || params.stdin
            || params.out_timestamp)
    {
        return Err(invalid_value_err(
            "multiport=true",
            "type, path, input, input-unix-stream, name, console, stdin and out-timestamp \
             belong on --virtio-console-port, not on a multiport virtio-console",
        ));
    }

    if let Some(sizes) = &params.max_queue_sizes {
        if params.hardware != SerialHardware::VirtioConsole {
            return Err(invalid_value_err(
                format!("{sizes:?}"),
                "max-queue-sizes is only supported for virtio-console hardware type",
            ));
        }
        // A multiport device has 2 * max-ports + 2 queues, which is checked once its ports are
        // known.
        if (!params.multiport && sizes.len() != 2) || !sizes.iter().all(|s| s.is_power_of_two()) {
            return Err(invalid_value_err(
                format!("{sizes:?}"),
                "max-queue-sizes must have 2 power-of-two entries",
            ));
        }
    }

    Ok(())
}

pub fn parse_serial_options(s: &str) -> Result<SerialParameters, String> {
    let params: SerialParameters = from_key_values(s)?;

    validate_serial_parameters(&params)?;

    Ok(params)
}

pub fn parse_virtio_console_port_options(s: &str) -> Result<VirtioConsolePortParameters, String> {
    let port: VirtioConsolePortParameters = from_key_values(s)?;
    if port.stdin && port.input.is_some() {
        return Err("Cannot specify both stdin and input options".to_string());
    }
    Ok(port)
}

/// Places each `--virtio-console-port` on its multiport virtio-console device.
///
/// Returns the port slots of each multiport device, keyed by its `num` and indexed by port ID.
/// Each device gets `max-ports` slots, or just enough for its ports if `max-ports` is not set.
pub fn assign_virtio_console_ports(
    serial_parameters: &BTreeMap<(SerialHardware, u8), SerialParameters>,
    ports: &[VirtioConsolePortParameters],
) -> Result<BTreeMap<u8, Vec<Option<VirtioConsolePortParameters>>>, String> {
    // The guest cannot tell ports with the same name apart.
    let mut names = BTreeSet::new();
    for name in ports.iter().filter_map(|p| p.name.as_deref()) {
        if !names.insert(name) {
            return Err(format!("duplicate virtio-console port name {name}"));
        }
    }

    let stdin_readers = serial_parameters.values().filter(|p| p.stdin).count()
        + ports.iter().filter(|p| p.stdin).count();
    if stdin_readers > 1 {
        return Err("only one serial device or virtio-console port can use stdin".to_string());
    }

    let devices: BTreeMap<u8, &SerialParameters> = serial_parameters
        .iter()
        .filter(|((hardware, _), p)| *hardware == SerialHardware::VirtioConsole && p.multiport)
        .map(|((_, num), p)| (*num, p))
        .collect();
    let mut ports_by_device: BTreeMap<u8, Vec<&VirtioConsolePortParameters>> =
        devices.keys().map(|num| (*num, Vec::new())).collect();
    for port in ports {
        let num = match (port.device_num, devices.keys().next()) {
            (Some(num), _) => num,
            (None, Some(&num)) if devices.len() == 1 => num,
            (None, _) => {
                return Err(format!(
                    "--virtio-console-port needs device-num when there are {} multiport \
                     virtio-console devices",
                    devices.len()
                ))
            }
        };
        ports_by_device
            .get_mut(&num)
            .ok_or_else(|| {
                format!("--virtio-console-port device-num={num} is not a multiport virtio-console")
            })?
            .push(port);
    }

    let mut slots_by_device = BTreeMap::new();
    for (num, ports) in ports_by_device {
        let device = devices[&num];
        let max_ports = match device.max_ports {
            Some(max_ports) => max_ports as usize,
            None => ports
                .iter()
                .filter_map(|p| p.id)
                .map(|id| (id as usize).saturating_add(1))
                .chain([ports.len()])
                .max()
                .unwrap_or_default(),
        };
        if max_ports == 0 {
            return Err(format!(
                "multiport virtio-console num={num} needs max-ports or a --virtio-console-port"
            ));
        }
        if max_ports > device_virtio_console::MAX_MULTIPORT_PORTS as usize {
            return Err(format!(
                "multiport virtio-console num={num} has more than {} ports",
                device_virtio_console::MAX_MULTIPORT_PORTS
            ));
        }

        // Ports with an explicit id take their slot first; the rest fill the lowest free ids in
        // command line order.
        let mut slots = vec![None; max_ports];
        for port in ports.iter().filter(|p| p.id.is_some()) {
            let id = port.id.unwrap_or_default() as usize;
            let slot = slots.get_mut(id).ok_or_else(|| {
                format!("virtio-console port id={id} is not less than max-ports={max_ports}")
            })?;
            if slot.is_some() {
                return Err(format!(
                    "multiport virtio-console num={num} has more than one port with id={id}"
                ));
            }
            *slot = Some((*port).clone());
        }
        for port in ports.iter().filter(|p| p.id.is_none()) {
            let slot = slots.iter_mut().find(|slot| slot.is_none()).ok_or_else(|| {
                format!("multiport virtio-console num={num} has more ports than max-ports={max_ports}")
            })?;
            *slot = Some((*port).clone());
        }

        if let Some(sizes) = &device.max_queue_sizes {
            if sizes.len() != 2 * max_ports + 2 {
                return Err(format!(
                    "max-queue-sizes of multiport virtio-console num={num} must have {} entries \
                     (2 * max-ports + 2)",
                    2 * max_ports + 2
                ));
            }
        }
        slots_by_device.insert(num, slots);
    }
    Ok(slots_by_device)
}

pub fn parse_bus_id_addr(v: &str) -> Result<(u8, u8, u16, u16), String> {
    debug!("parse_bus_id_addr: {}", v);
    let mut ids = v.split(':');
    let errorre = move |item| move |e| format!("{item}: {e}");
    match (ids.next(), ids.next(), ids.next(), ids.next()) {
        (Some(bus_id), Some(addr), Some(vid), Some(pid)) => {
            let bus_id = bus_id.parse::<u8>().map_err(errorre("bus_id"))?;
            let addr = addr.parse::<u8>().map_err(errorre("addr"))?;
            let vid = u16::from_str_radix(vid, 16).map_err(errorre("vid"))?;
            let pid = u16::from_str_radix(pid, 16).map_err(errorre("pid"))?;
            Ok((bus_id, addr, vid, pid))
        }
        _ => Err(String::from("BUS_ID:ADDR:BUS_NUM:DEV_NUM")),
    }
}

pub fn invalid_value_err<T: AsRef<str>, S: ToString>(value: T, expected: S) -> String {
    format!("invalid value {}: {}", value.as_ref(), expected.to_string())
}

#[derive(Debug, Serialize, Deserialize, FromKeyValues)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct BatteryConfig {
    #[serde(rename = "type", default)]
    pub type_: BatteryType,
}

pub fn parse_cpu_btreemap_u32(s: &str) -> Result<BTreeMap<usize, u32>, String> {
    let mut parsed_btreemap: BTreeMap<usize, u32> = BTreeMap::default();
    for cpu_pair in s.split(',') {
        let assignment: Vec<&str> = cpu_pair.split('=').collect();
        if assignment.len() != 2 {
            return Err(invalid_value_err(
                cpu_pair,
                "Invalid CPU pair syntax, missing '='",
            ));
        }
        let cpu = assignment[0].parse().map_err(|_| {
            invalid_value_err(assignment[0], "CPU index must be a non-negative integer")
        })?;
        let val = assignment[1].parse().map_err(|_| {
            invalid_value_err(assignment[1], "CPU property must be a non-negative integer")
        })?;
        if parsed_btreemap.insert(cpu, val).is_some() {
            return Err(invalid_value_err(cpu_pair, "CPU index must be unique"));
        }
    }
    Ok(parsed_btreemap)
}

#[cfg(all(
    target_arch = "aarch64",
    any(target_os = "android", target_os = "linux")
))]
pub fn parse_cpu_frequencies(s: &str) -> Result<BTreeMap<usize, Vec<u32>>, String> {
    let mut cpu_frequencies: BTreeMap<usize, Vec<u32>> = BTreeMap::default();
    for cpufreq_assigns in s.split(';') {
        let assignment: Vec<&str> = cpufreq_assigns.split('=').collect();
        if assignment.len() != 2 {
            return Err(invalid_value_err(
                cpufreq_assigns,
                "invalid CPU freq syntax",
            ));
        }
        let cpu = assignment[0].parse().map_err(|_| {
            invalid_value_err(assignment[0], "CPU index must be a non-negative integer")
        })?;
        let freqs = assignment[1]
            .split(',')
            .map(|x| x.parse::<u32>().unwrap())
            .collect::<Vec<_>>();
        if cpu_frequencies.insert(cpu, freqs).is_some() {
            return Err(invalid_value_err(
                cpufreq_assigns,
                "CPU index must be unique",
            ));
        }
    }
    Ok(cpu_frequencies)
}

pub fn from_key_values<'a, T: Deserialize<'a>>(value: &'a str) -> Result<T, String> {
    serde_keyvalue::from_key_values(value).map_err(|e| e.to_string())
}

/// Parse a list of guest to host CPU mappings.
///
/// Each mapping consists of a single guest CPU index mapped to one or more host CPUs in the form
/// accepted by `CpuSet::from_str`:
///
///  `<GUEST-CPU>=<HOST-CPU-SET>[:<GUEST-CPU>=<HOST-CPU-SET>[:...]]`
pub fn parse_cpu_affinity(s: &str) -> Result<VcpuAffinity, String> {
    if s.contains('=') {
        let mut affinity_map = BTreeMap::new();
        for cpu_pair in s.split(':') {
            let assignment: Vec<&str> = cpu_pair.split('=').collect();
            if assignment.len() != 2 {
                return Err(invalid_value_err(
                    cpu_pair,
                    "invalid VCPU assignment syntax",
                ));
            }
            let guest_cpu = assignment[0].parse().map_err(|_| {
                invalid_value_err(assignment[0], "CPU index must be a non-negative integer")
            })?;
            let host_cpu_set = CpuSet::from_str(assignment[1])?;
            if affinity_map.insert(guest_cpu, host_cpu_set).is_some() {
                return Err(invalid_value_err(cpu_pair, "VCPU index must be unique"));
            }
        }
        Ok(VcpuAffinity::PerVcpu(affinity_map))
    } else {
        Ok(VcpuAffinity::Global(CpuSet::from_str(s)?))
    }
}

pub fn parse_pflash_parameters(s: &str) -> Result<PflashParameters, String> {
    let pflash_parameters: PflashParameters = from_key_values(s)?;

    Ok(pflash_parameters)
}

// BTreeMaps serialize fine, as long as their keys are trivial types. A tuple does not
// work, hence the need to convert to/from a vector form.
mod serde_serial_params {
    use std::iter::FromIterator;

    use serde::Deserializer;
    use serde::Serializer;

    use super::*;

    pub fn serialize<S>(
        params: &BTreeMap<(SerialHardware, u8), SerialParameters>,
        ser: S,
    ) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        let v: Vec<(&(SerialHardware, u8), &SerialParameters)> = params.iter().collect();
        serde::Serialize::serialize(&v, ser)
    }

    pub fn deserialize<'a, D>(
        de: D,
    ) -> Result<BTreeMap<(SerialHardware, u8), SerialParameters>, D::Error>
    where
        D: Deserializer<'a>,
    {
        let params: Vec<((SerialHardware, u8), SerialParameters)> =
            serde::Deserialize::deserialize(de)?;
        Ok(BTreeMap::from_iter(params))
    }
}

/// Aggregate of all configurable options for a running VM.
#[derive(Serialize, Deserialize)]
#[remain::sorted]
pub struct Config {
    pub acpi_tables: Vec<PathBuf>,
    #[cfg(feature = "android_display")]
    pub android_display_service: Option<String>,
    pub android_fstab: Option<PathBuf>,
    pub async_executor: Option<ExecutorKind>,
    #[cfg(feature = "balloon")]
    pub balloon: bool,
    #[cfg(feature = "balloon")]
    pub balloon_bias: i64,
    #[cfg(feature = "balloon")]
    pub balloon_control: Option<PathBuf>,
    #[cfg(feature = "balloon")]
    pub balloon_page_reporting: bool,
    #[cfg(feature = "balloon")]
    pub balloon_ws_num_bins: u8,
    #[cfg(feature = "balloon")]
    pub balloon_ws_reporting: bool,
    pub battery_config: Option<BatteryConfig>,
    #[cfg(windows)]
    pub block_control_tube: Vec<Tube>,
    #[cfg(windows)]
    pub block_vhost_user_tube: Vec<Tube>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub boost_uclamp: bool,
    pub boot_cpu: usize,
    #[cfg(target_arch = "x86_64")]
    pub break_linux_pci_config_io: bool,
    #[cfg(windows)]
    pub broker_shutdown_event: Option<Event>,
    #[cfg(target_arch = "x86_64")]
    pub bus_lock_ratelimit: u64,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub coiommu_param: Option<devices::CoIommuParameters>,
    pub core_scheduling: bool,
    pub cpu_capacity: BTreeMap<usize, u32>, // CPU index -> capacity
    pub cpu_clusters: Vec<CpuSet>,
    pub cpu_freq_domains: Vec<CpuSet>,
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "android", target_os = "linux")
    ))]
    pub cpu_frequencies_khz: BTreeMap<usize, Vec<u32>>, // CPU index -> frequencies
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "android", target_os = "linux")
    ))]
    pub cpu_ipc_ratio: BTreeMap<usize, u32>, // CPU index -> IPC Ratio
    #[cfg(feature = "crash-report")]
    pub crash_pipe_name: Option<String>,
    #[cfg(feature = "crash-report")]
    pub crash_report_uuid: Option<String>,
    pub delay_rt: bool,
    pub dev_pm: Option<DevicePowerManagerConfig>,
    pub device_tree_overlay: Vec<DtboOption>,
    pub disable_virtio_intx: bool,
    // Disks that run as an automatically setup vhost-user backend.
    #[cfg(windows)]
    pub disks_auto_vhost_user: Vec<device_virtio_block::DiskOption>,
    pub display_input_height: Option<u32>,
    pub display_input_width: Option<u32>,
    pub display_window_keyboard: bool,
    pub display_window_mouse: bool,
    pub dump_device_tree_blob: Option<PathBuf>,
    pub dynamic_power_coefficient: BTreeMap<usize, u32>,
    pub enable_fw_cfg: bool,
    pub enable_hwp: bool,
    pub executable_path: Option<Executable>,
    #[cfg(windows)]
    pub exit_stats: bool,
    pub fdt_position: Option<FdtPosition>,
    #[cfg(all(target_os = "android", target_arch = "aarch64"))]
    pub ffa: Option<FfaConfig>,
    pub file_backed_mappings_mmio: Vec<FileBackedMappingParameters>,
    pub file_backed_mappings_ram: Vec<FileBackedMappingParameters>,
    pub force_calibrated_tsc_leaf: bool,
    pub force_disable_readonly_mem: bool,
    pub force_s2idle: bool,
    pub fw_cfg_parameters: Vec<FwCfgParameters>,
    #[cfg(feature = "gdb")]
    pub gdb: Option<u32>,
    #[cfg(all(windows, feature = "gpu"))]
    pub gpu_backend_config: Option<GpuBackendConfig>,
    #[cfg(all(unix, feature = "gpu"))]
    pub gpu_cgroup_path: Option<PathBuf>,
    #[cfg(feature = "gpu")]
    pub gpu_parameters: Option<GpuParameters>,
    #[cfg(all(any(target_os = "android", target_os = "linux"), feature = "gpu"))]
    pub gpu_render_server_fd: Option<RawDescriptor>,
    #[cfg(all(unix, feature = "gpu"))]
    pub gpu_render_server_parameters: Option<GpuRenderServerParameters>,
    #[cfg(all(unix, feature = "gpu"))]
    pub gpu_server_cgroup_path: Option<PathBuf>,
    #[cfg(all(windows, feature = "gpu"))]
    pub gpu_vmm_config: Option<GpuVmmConfig>,
    pub host_cpu_topology: bool,
    #[cfg(windows)]
    pub host_guid: Option<String>,
    pub hugepages: bool,
    pub hypervisor: Option<HypervisorKind>,
    #[cfg(feature = "balloon")]
    pub init_memory: Option<u64>,
    pub initrd_path: Option<PathBuf>,
    #[cfg(all(windows, feature = "gpu"))]
    pub input_event_split_config: Option<InputEventSplitConfig>,
    pub irq_chip: Option<IrqChipKind>,
    pub itmt: bool,
    pub jail_config: Option<JailConfig>,
    #[cfg(windows)]
    pub kernel_log_file: Option<String>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub lock_guest_memory: bool,
    #[cfg(windows)]
    pub log_file: Option<String>,
    #[cfg(windows)]
    pub logs_directory: Option<String>,
    #[cfg(all(feature = "media", feature = "video-decoder"))]
    pub media_decoder: Vec<VideoDeviceConfig>,
    pub memory: Option<u64>,
    pub memory_file: Option<PathBuf>,
    pub mmio_address_ranges: Vec<AddressRange>,
    #[cfg(target_arch = "aarch64")]
    pub mte: ToggleMode,
    pub name: Option<String>,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub nested: NestedConfig,
    #[cfg(windows)]
    pub net_vhost_user_tube: Option<Tube>,
    pub no_i8042: bool,
    pub no_pmu: bool,
    pub no_rtc: bool,
    pub no_smt: bool,
    pub params: Vec<String>,
    pub pci_config: PciConfig,
    #[cfg(feature = "pci-hotplug")]
    pub pci_hotplug_slots: Option<u8>,
    pub per_vm_core_scheduling: bool,
    pub pflash_parameters: Option<PflashParameters>,
    #[cfg(feature = "process-invariants")]
    pub process_invariants_data_handle: Option<u64>,
    #[cfg(feature = "process-invariants")]
    pub process_invariants_data_size: Option<usize>,
    #[cfg(windows)]
    pub product_channel: Option<String>,
    #[cfg(windows)]
    pub product_name: Option<String>,
    #[cfg(windows)]
    pub product_version: Option<String>,
    pub protection_type: ProtectionType,
    pub pstore: Option<Pstore>,
    #[cfg(feature = "pvclock")]
    pub pvclock: bool,
    /// Must be `Some` iff `protection_type == ProtectionType::UnprotectedWithFirmware`.
    pub pvm_fw: Option<PathBuf>,
    pub restore_path: Option<PathBuf>,
    pub rt_cpus: CpuSet,
    /// Note: virtio-console devices are present both in the serial_parameters field and in the
    /// virtio_device_modules field. They are only present in serial_parameters so that they get
    /// included in the get_serial_cmdline flow.
    #[serde(with = "serde_serial_params")]
    pub serial_parameters: BTreeMap<(SerialHardware, u8), SerialParameters>,
    #[cfg(windows)]
    pub service_pipe_name: Option<String>,
    #[cfg(feature = "media")]
    pub simple_media_device: bool,
    #[cfg(any(feature = "slirp-ring-capture", feature = "slirp-debug"))]
    pub slirp_capture_file: Option<String>,
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    pub smbios: SmbiosOptions,
    pub smccc_trng: bool,
    #[cfg(all(windows, feature = "audio"))]
    pub snd_split_configs: Vec<SndSplitConfig>,
    pub socket_path: Option<PathBuf>,
    #[cfg(feature = "audio")]
    pub sound: Option<PathBuf>,
    pub stub_pci_devices: Vec<StubPciParameters>,
    pub suspended: bool,
    pub suspended_vcpus: bool,
    #[cfg(target_arch = "aarch64")]
    pub sve: Option<SveConfig>,
    pub swap_dir: Option<PathBuf>,
    pub swiotlb: Option<u64>,
    #[cfg(target_os = "android")]
    pub task_profiles: Vec<String>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub unmap_guest_memory_on_fork: bool,
    pub usb: bool,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[cfg(feature = "media")]
    pub v4l2_proxy: Vec<PathBuf>,
    pub vcpu_affinity: Option<VcpuAffinity>,
    pub vcpu_cgroup_path: Option<PathBuf>,
    pub vcpu_count: Option<usize>,
    #[cfg(target_arch = "x86_64")]
    pub vcpu_hybrid_type: BTreeMap<usize, CpuHybridType>, // CPU index -> hybrid type
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub vfio: Vec<super::sys::config::VfioOption>,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub vfio_isolate_hotplug: bool,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    pub vfio_platform_pm: bool,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[cfg(target_arch = "aarch64")]
    pub vhost_scmi: bool,
    #[cfg(any(target_os = "android", target_os = "linux"))]
    #[cfg(target_arch = "aarch64")]
    pub vhost_scmi_device: PathBuf,
    pub vhost_user: Vec<VhostUserFrontendOption>,
    pub vhost_user_connect_timeout_ms: Option<u64>,
    #[cfg(feature = "video-decoder")]
    pub video_dec: Vec<VideoDeviceConfig>,
    #[cfg(feature = "video-encoder")]
    pub video_enc: Vec<VideoDeviceConfig>,
    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "android", target_os = "linux")
    ))]
    pub virt_cpufreq: bool,
    pub virt_cpufreq_v2: bool,
    #[serde(default)]
    pub virtio_device_modules: Vec<AnyVirtioDeviceModule>,
    pub virtio_input: Vec<InputDeviceOption>,
    pub wayland_socket_paths: BTreeMap<String, PathBuf>,
    #[cfg(all(windows, feature = "gpu"))]
    pub window_procedure_thread_split_config: Option<WindowProcedureThreadSplitConfig>,
    pub x_display: Option<String>,
}

impl Default for Config {
    fn default() -> Config {
        Config {
            acpi_tables: Vec::new(),
            #[cfg(feature = "android_display")]
            android_display_service: None,
            android_fstab: None,
            async_executor: None,
            #[cfg(feature = "balloon")]
            balloon: true,
            #[cfg(feature = "balloon")]
            balloon_bias: 0,
            #[cfg(feature = "balloon")]
            balloon_control: None,
            #[cfg(feature = "balloon")]
            balloon_page_reporting: false,
            #[cfg(feature = "balloon")]
            balloon_ws_num_bins: VIRTIO_BALLOON_WS_DEFAULT_NUM_BINS,
            #[cfg(feature = "balloon")]
            balloon_ws_reporting: false,
            battery_config: None,
            boot_cpu: 0,
            #[cfg(windows)]
            block_control_tube: Vec::new(),
            #[cfg(windows)]
            block_vhost_user_tube: Vec::new(),
            #[cfg(target_arch = "x86_64")]
            break_linux_pci_config_io: false,
            #[cfg(windows)]
            broker_shutdown_event: None,
            #[cfg(target_arch = "x86_64")]
            bus_lock_ratelimit: 0,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            coiommu_param: None,
            core_scheduling: true,
            #[cfg(feature = "crash-report")]
            crash_pipe_name: None,
            #[cfg(feature = "crash-report")]
            crash_report_uuid: None,
            cpu_capacity: BTreeMap::new(),
            cpu_clusters: Vec::new(),
            #[cfg(all(
                target_arch = "aarch64",
                any(target_os = "android", target_os = "linux")
            ))]
            cpu_frequencies_khz: BTreeMap::new(),
            cpu_freq_domains: Vec::new(),
            #[cfg(all(
                target_arch = "aarch64",
                any(target_os = "android", target_os = "linux")
            ))]
            cpu_ipc_ratio: BTreeMap::new(),
            delay_rt: false,
            device_tree_overlay: Vec::new(),
            dev_pm: None,
            #[cfg(windows)]
            disks_auto_vhost_user: Vec::new(),
            disable_virtio_intx: false,
            display_input_height: None,
            display_input_width: None,
            display_window_keyboard: false,
            display_window_mouse: false,
            dump_device_tree_blob: None,
            dynamic_power_coefficient: BTreeMap::new(),
            enable_fw_cfg: false,
            enable_hwp: false,
            executable_path: None,
            #[cfg(windows)]
            exit_stats: false,
            fdt_position: None,
            #[cfg(all(target_os = "android", target_arch = "aarch64"))]
            ffa: None,
            file_backed_mappings_mmio: Vec::new(),
            file_backed_mappings_ram: Vec::new(),
            force_calibrated_tsc_leaf: false,
            force_disable_readonly_mem: false,
            force_s2idle: false,
            fw_cfg_parameters: Vec::new(),
            #[cfg(feature = "gdb")]
            gdb: None,
            #[cfg(all(windows, feature = "gpu"))]
            gpu_backend_config: None,
            #[cfg(feature = "gpu")]
            gpu_parameters: None,
            #[cfg(all(any(target_os = "android", target_os = "linux"), feature = "gpu"))]
            gpu_render_server_fd: None,
            #[cfg(all(unix, feature = "gpu"))]
            gpu_render_server_parameters: None,
            #[cfg(all(unix, feature = "gpu"))]
            gpu_cgroup_path: None,
            #[cfg(all(unix, feature = "gpu"))]
            gpu_server_cgroup_path: None,
            #[cfg(all(windows, feature = "gpu"))]
            gpu_vmm_config: None,
            host_cpu_topology: false,
            #[cfg(windows)]
            host_guid: None,
            #[cfg(windows)]
            product_version: None,
            #[cfg(windows)]
            product_channel: None,
            hugepages: false,
            hypervisor: None,
            #[cfg(feature = "balloon")]
            init_memory: None,
            initrd_path: None,
            #[cfg(all(windows, feature = "gpu"))]
            input_event_split_config: None,
            irq_chip: None,
            itmt: false,
            jail_config: if !cfg!(feature = "default-no-sandbox") {
                Some(Default::default())
            } else {
                None
            },
            #[cfg(windows)]
            kernel_log_file: None,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            lock_guest_memory: false,
            #[cfg(windows)]
            log_file: None,
            #[cfg(windows)]
            logs_directory: None,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            boost_uclamp: false,
            #[cfg(all(feature = "media", feature = "video-decoder"))]
            media_decoder: Default::default(),
            memory: None,
            memory_file: None,
            mmio_address_ranges: Vec::new(),
            #[cfg(target_arch = "aarch64")]
            mte: ToggleMode::Off,
            name: None,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            nested: NestedConfig::default(),
            #[cfg(windows)]
            net_vhost_user_tube: None,
            no_i8042: false,
            no_pmu: false,
            no_rtc: false,
            no_smt: false,
            params: Vec::new(),
            pci_config: Default::default(),
            #[cfg(feature = "pci-hotplug")]
            pci_hotplug_slots: None,
            per_vm_core_scheduling: false,
            pflash_parameters: None,
            #[cfg(feature = "process-invariants")]
            process_invariants_data_handle: None,
            #[cfg(feature = "process-invariants")]
            process_invariants_data_size: None,
            #[cfg(windows)]
            product_name: None,
            protection_type: ProtectionType::Unprotected,
            pstore: None,
            #[cfg(feature = "pvclock")]
            pvclock: false,
            pvm_fw: None,
            restore_path: None,
            rt_cpus: Default::default(),
            serial_parameters: BTreeMap::new(),
            #[cfg(windows)]
            service_pipe_name: None,
            #[cfg(feature = "media")]
            simple_media_device: Default::default(),
            #[cfg(any(feature = "slirp-ring-capture", feature = "slirp-debug"))]
            slirp_capture_file: None,
            #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
            smbios: SmbiosOptions::default(),
            smccc_trng: false,
            #[cfg(all(windows, feature = "audio"))]
            snd_split_configs: Vec::new(),
            socket_path: None,
            #[cfg(feature = "audio")]
            sound: None,
            stub_pci_devices: Vec::new(),
            suspended: false,
            suspended_vcpus: false,
            #[cfg(target_arch = "aarch64")]
            sve: None,
            swap_dir: None,
            swiotlb: None,
            #[cfg(target_os = "android")]
            task_profiles: Vec::new(),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            unmap_guest_memory_on_fork: false,
            usb: true,
            vcpu_affinity: None,
            vcpu_cgroup_path: None,
            vcpu_count: None,
            #[cfg(target_arch = "x86_64")]
            vcpu_hybrid_type: BTreeMap::new(),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            vfio: Vec::new(),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            vfio_isolate_hotplug: false,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            vfio_platform_pm: false,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            #[cfg(target_arch = "aarch64")]
            vhost_scmi: false,
            #[cfg(any(target_os = "android", target_os = "linux"))]
            #[cfg(target_arch = "aarch64")]
            vhost_scmi_device: PathBuf::from(VHOST_SCMI_PATH),
            vhost_user: Vec::new(),
            vhost_user_connect_timeout_ms: None,
            #[cfg(feature = "video-decoder")]
            video_dec: Vec::new(),
            #[cfg(feature = "video-encoder")]
            video_enc: Vec::new(),
            #[cfg(all(
                target_arch = "aarch64",
                any(target_os = "android", target_os = "linux")
            ))]
            virt_cpufreq: false,
            virt_cpufreq_v2: false,
            virtio_device_modules: Vec::new(),
            virtio_input: Vec::new(),
            #[cfg(any(target_os = "android", target_os = "linux"))]
            #[cfg(feature = "media")]
            v4l2_proxy: Vec::new(),
            wayland_socket_paths: BTreeMap::new(),
            #[cfg(windows)]
            window_procedure_thread_split_config: None,
            x_display: None,
        }
    }
}

pub fn validate_config(cfg: &mut Config) -> std::result::Result<(), String> {
    if cfg.executable_path.is_none() {
        return Err("Executable is not specified".to_string());
    }

    #[cfg(feature = "gpu")]
    {
        crate::crosvm::gpu_config::validate_gpu_config(cfg)?;
    }
    #[cfg(feature = "gdb")]
    if cfg.gdb.is_some() && cfg.vcpu_count.unwrap_or(1) != 1 {
        return Err("`gdb` requires the number of vCPU to be 1".to_string());
    }
    if cfg.host_cpu_topology {
        if cfg.no_smt {
            return Err(
                "`host-cpu-topology` cannot be set at the same time as `no_smt`, since \
                the smt of the Guest is the same as that of the Host when \
                `host-cpu-topology` is set."
                    .to_string(),
            );
        }

        let pcpu_count =
            base::number_of_online_cores().expect("Could not read number of online cores");
        if let Some(vcpu_count) = cfg.vcpu_count {
            if pcpu_count != vcpu_count {
                return Err(format!(
                    "`host-cpu-topology` requires the count of vCPUs({vcpu_count}) to equal the \
                            count of online CPUs({pcpu_count}) on host."
                ));
            }
        } else {
            cfg.vcpu_count = Some(pcpu_count);
        }

        match &cfg.vcpu_affinity {
            None => {
                let vcpu_count = cfg.vcpu_count.unwrap();
                let max_cores = base::number_of_logical_cores()
                    .expect("Could not read number of logical cores");
                let affinity_map =
                    default_vcpu_affinity_map(vcpu_count, max_cores, base::is_cpu_online);
                cfg.vcpu_affinity = Some(VcpuAffinity::PerVcpu(affinity_map));
            }
            _ => {
                return Err(
                    "`host-cpu-topology` requires not to set `cpu-affinity` at the same time"
                        .to_string(),
                );
            }
        }

        if !cfg.cpu_capacity.is_empty() {
            return Err(
                "`host-cpu-topology` requires not to set `cpu-capacity` at the same time"
                    .to_string(),
            );
        }

        if !cfg.cpu_clusters.is_empty() {
            return Err(
                "`host-cpu-topology` requires not to set `cpu clusters` at the same time"
                    .to_string(),
            );
        }
    }

    if cfg.boot_cpu >= cfg.vcpu_count.unwrap_or(1) {
        log::warn!("boot_cpu selection cannot be higher than vCPUs available, defaulting to 0");
        cfg.boot_cpu = 0;
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "android", target_os = "linux")
    ))]
    if !cfg.cpu_frequencies_khz.is_empty() {
        if !cfg.virt_cpufreq_v2 {
            return Err("`cpu-frequencies` requires `virt-cpufreq-upstream`".to_string());
        }

        if cfg.host_cpu_topology {
            return Err(
                "`host-cpu-topology` cannot be used with 'cpu-frequencies` at the same time"
                    .to_string(),
            );
        }
    }

    #[cfg(all(
        target_arch = "aarch64",
        any(target_os = "android", target_os = "linux")
    ))]
    if cfg.virt_cpufreq {
        if !cfg.host_cpu_topology && (cfg.vcpu_affinity.is_none() || cfg.cpu_capacity.is_empty()) {
            return Err("`virt-cpufreq` requires 'host-cpu-topology' enabled or \
                       have vcpu_affinity and cpu_capacity configured"
                .to_string());
        }
    }
    #[cfg(target_arch = "x86_64")]
    if !cfg.vcpu_hybrid_type.is_empty() {
        if cfg.host_cpu_topology {
            return Err("`core-types` cannot be set with `host-cpu-topology`.".to_string());
        }
        check_host_hybrid_support(&CpuIdCall::new(__cpuid_count, __cpuid))
            .map_err(|e| format!("the cpu doesn't support `core-types`: {e}"))?;
        if cfg.vcpu_hybrid_type.len() != cfg.vcpu_count.unwrap_or(1) {
            return Err("`core-types` must be set for all virtual CPUs".to_string());
        }
        for cpu_id in 0..cfg.vcpu_count.unwrap_or(1) {
            if !cfg.vcpu_hybrid_type.contains_key(&cpu_id) {
                return Err("`core-types` must be set for all virtual CPUs".to_string());
            }
        }
    }
    #[cfg(target_arch = "x86_64")]
    if cfg.enable_hwp && !cfg.host_cpu_topology {
        return Err("setting `enable-hwp` requires `host-cpu-topology` is set.".to_string());
    }
    #[cfg(target_arch = "x86_64")]
    if cfg.itmt {
        use std::collections::BTreeSet;
        // ITMT only works on the case each vCPU is 1:1 mapping to a pCPU.
        // `host-cpu-topology` has already set this 1:1 mapping. If no
        // `host-cpu-topology`, we need check the cpu affinity setting.
        if !cfg.host_cpu_topology {
            // only VcpuAffinity::PerVcpu supports setting cpu affinity
            // for each vCPU.
            if let Some(VcpuAffinity::PerVcpu(v)) = &cfg.vcpu_affinity {
                // ITMT allows more pCPUs than vCPUs.
                if v.len() != cfg.vcpu_count.unwrap_or(1) {
                    return Err("`itmt` requires affinity to be set for every vCPU.".to_string());
                }

                let mut pcpu_set = BTreeSet::new();
                for cpus in v.values() {
                    if cpus.len() != 1 {
                        return Err(
                            "`itmt` requires affinity to be set 1 pCPU for 1 vCPU.".to_owned()
                        );
                    }
                    // Ensure that each vCPU corresponds to a different pCPU to avoid pCPU sharing,
                    // otherwise it will seriously affect the ITMT scheduling optimization effect.
                    if !pcpu_set.insert(cpus[0]) {
                        return Err(
                            "`cpu_host` requires affinity to be set different pVPU for each vCPU."
                                .to_owned(),
                        );
                    }
                }
            } else {
                return Err("`itmt` requires affinity to be set for every vCPU.".to_string());
            }
        }
        if !cfg.enable_hwp {
            return Err("setting `itmt` requires `enable-hwp` is set.".to_string());
        }
    }

    #[cfg(feature = "balloon")]
    {
        if !cfg.balloon && cfg.balloon_control.is_some() {
            return Err("'balloon-control' requires enabled balloon".to_string());
        }

        if !cfg.balloon && cfg.balloon_page_reporting {
            return Err("'balloon_page_reporting' requires enabled balloon".to_string());
        }
    }

    // TODO(b/253386409): Vmm-swap only support sandboxed devices until vmm-swap use
    // `devices::Suspendable` to suspend devices.
    #[cfg(feature = "swap")]
    if cfg.swap_dir.is_some() && cfg.jail_config.is_none() {
        return Err("'swap' and 'disable-sandbox' are mutually exclusive".to_string());
    }

    let multiport_uses_stdin = cfg.virtio_device_modules.iter().any(|module| {
        matches!(
            module,
            AnyVirtioDeviceModule::Console(
                device_virtio_console::VirtioConsoleModule::Multi { ports, .. }
            ) if ports.iter().flatten().any(|p| p.stdin)
        )
    });
    set_default_serial_parameters(
        &mut cfg.serial_parameters,
        cfg.vhost_user
            .iter()
            .any(|opt| opt.type_ == DeviceType::Console),
        multiport_uses_stdin,
    );

    for mapping in cfg
        .file_backed_mappings_mmio
        .iter_mut()
        .chain(cfg.file_backed_mappings_ram.iter_mut())
    {
        validate_file_backed_mapping(mapping)?;
    }

    // Validate platform specific things
    super::sys::config::validate_config(cfg)
}

fn default_vcpu_affinity_map(
    vcpu_count: usize,
    max_cores: usize,
    is_cpu_online: impl Fn(usize) -> bool,
) -> BTreeMap<usize, CpuSet> {
    let mut affinity_map = BTreeMap::new();
    let mut vcpu_id = 0;
    for cpu_id in 0..max_cores {
        if is_cpu_online(cpu_id) {
            affinity_map.insert(vcpu_id, CpuSet::new([cpu_id]));
            vcpu_id += 1;
        }
        if vcpu_id >= vcpu_count {
            // Exit early if we've allocated all the vcpu's.
            break;
        }
    }
    affinity_map
}

fn validate_file_backed_mapping(mapping: &mut FileBackedMappingParameters) -> Result<(), String> {
    let pagesize_mask = pagesize() as u64 - 1;
    let aligned_address = mapping.address & !pagesize_mask;
    let aligned_size =
        ((mapping.address + mapping.size + pagesize_mask) & !pagesize_mask) - aligned_address;

    if mapping.align {
        mapping.address = aligned_address;
        mapping.size = aligned_size;
    } else if aligned_address != mapping.address || aligned_size != mapping.size {
        return Err(
            "--file-backed-mapping addr and size parameters must be page size aligned".to_string(),
        );
    }

    Ok(())
}

#[cfg(test)]
#[allow(clippy::needless_update)]
mod tests {
    use argh::FromArgs;
    use devices::PciClassCode;
    use devices::StubPciParameters;
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    use uuid::uuid;

    use super::*;

    fn config_from_args(args: &[&str]) -> Config {
        crate::crosvm::cmdline::RunCommand::from_args(&[], args)
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn parse_cpu_opts() {
        let res: CpuOptions = from_key_values("").unwrap();
        assert_eq!(res, CpuOptions::default());

        // num_cores
        let res: CpuOptions = from_key_values("12").unwrap();
        assert_eq!(
            res,
            CpuOptions {
                num_cores: Some(12),
                ..Default::default()
            }
        );

        let res: CpuOptions = from_key_values("num-cores=16").unwrap();
        assert_eq!(
            res,
            CpuOptions {
                num_cores: Some(16),
                ..Default::default()
            }
        );

        // clusters
        let res: CpuOptions = from_key_values("clusters=[[0],[1],[2],[3]]").unwrap();
        assert_eq!(
            res,
            CpuOptions {
                clusters: vec![
                    CpuSet::new([0]),
                    CpuSet::new([1]),
                    CpuSet::new([2]),
                    CpuSet::new([3])
                ],
                ..Default::default()
            }
        );

        let res: CpuOptions = from_key_values("clusters=[[0-3]]").unwrap();
        assert_eq!(
            res,
            CpuOptions {
                clusters: vec![CpuSet::new([0, 1, 2, 3])],
                ..Default::default()
            }
        );

        let res: CpuOptions = from_key_values("clusters=[[0,2],[1,3],[4-7,12]]").unwrap();
        assert_eq!(
            res,
            CpuOptions {
                clusters: vec![
                    CpuSet::new([0, 2]),
                    CpuSet::new([1, 3]),
                    CpuSet::new([4, 5, 6, 7, 12])
                ],
                ..Default::default()
            }
        );

        #[cfg(target_arch = "x86_64")]
        {
            let res: CpuOptions = from_key_values("core-types=[atom=[1,3-7],core=[0,2]]").unwrap();
            assert_eq!(
                res,
                CpuOptions {
                    core_types: Some(CpuCoreType {
                        atom: CpuSet::new([1, 3, 4, 5, 6, 7]),
                        core: CpuSet::new([0, 2])
                    }),
                    ..Default::default()
                }
            );
        }

        // All together
        let res: CpuOptions = from_key_values("16,clusters=[[0],[4-6],[7]]").unwrap();
        assert_eq!(
            res,
            CpuOptions {
                num_cores: Some(16),
                clusters: vec![CpuSet::new([0]), CpuSet::new([4, 5, 6]), CpuSet::new([7])],
                ..Default::default()
            }
        );

        let res: CpuOptions = from_key_values("clusters=[[0-7],[30-31]],num-cores=32").unwrap();
        assert_eq!(
            res,
            CpuOptions {
                num_cores: Some(32),
                clusters: vec![CpuSet::new([0, 1, 2, 3, 4, 5, 6, 7]), CpuSet::new([30, 31])],
                ..Default::default()
            }
        );
    }

    #[test]
    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    fn parse_nested_config() {
        for (arg, mode) in [
            ("off", NestedMode::Off),
            ("auto", NestedMode::Auto),
            ("on", NestedMode::On),
            ("mode=off", NestedMode::Off),
            ("mode=auto", NestedMode::Auto),
            ("mode=on", NestedMode::On),
        ] {
            assert_eq!(
                from_key_values::<NestedConfig>(arg).unwrap(),
                NestedConfig { mode }
            );
        }
        #[cfg(target_arch = "x86_64")]
        assert_eq!(NestedConfig::default().mode, NestedMode::Auto);
        #[cfg(target_arch = "aarch64")]
        assert_eq!(NestedConfig::default().mode, NestedMode::Off);

        from_key_values::<NestedConfig>("maybe").unwrap_err();
        from_key_values::<NestedConfig>("mode=maybe").unwrap_err();
        from_key_values::<NestedConfig>("bogus=true").unwrap_err();
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn parse_cpu_mte_config() {
        assert_eq!(
            from_key_values::<CpuOptions>("mte=[auto=true]")
                .unwrap()
                .mte,
            Some(MteConfig { auto: true })
        );
        assert_eq!(
            from_key_values::<CpuOptions>("mte=[auto=false]")
                .unwrap()
                .mte,
            Some(MteConfig { auto: false })
        );
    }

    #[test]
    fn parse_cpu_set_single() {
        assert_eq!(
            CpuSet::from_str("123").expect("parse failed"),
            CpuSet::new([123])
        );
    }

    #[test]
    fn parse_cpu_set_list() {
        assert_eq!(
            CpuSet::from_str("0,1,2,3").expect("parse failed"),
            CpuSet::new([0, 1, 2, 3])
        );
    }

    #[test]
    fn parse_cpu_set_range() {
        assert_eq!(
            CpuSet::from_str("0-3").expect("parse failed"),
            CpuSet::new([0, 1, 2, 3])
        );
    }

    #[test]
    fn parse_cpu_set_list_of_ranges() {
        assert_eq!(
            CpuSet::from_str("3-4,7-9,18").expect("parse failed"),
            CpuSet::new([3, 4, 7, 8, 9, 18])
        );
    }

    #[test]
    fn parse_cpu_set_repeated() {
        // For now, allow duplicates - they will be handled gracefully by the vec to cpu_set_t
        // conversion.
        assert_eq!(
            CpuSet::from_str("1,1,1").expect("parse failed"),
            CpuSet::new([1, 1, 1])
        );
    }

    #[test]
    fn parse_cpu_set_negative() {
        // Negative CPU numbers are not allowed.
        CpuSet::from_str("-3").expect_err("parse should have failed");
    }

    #[test]
    fn parse_cpu_set_reverse_range() {
        // Ranges must be from low to high.
        CpuSet::from_str("5-2").expect_err("parse should have failed");
    }

    #[test]
    fn parse_cpu_set_open_range() {
        CpuSet::from_str("3-").expect_err("parse should have failed");
    }

    #[test]
    fn parse_cpu_set_extra_comma() {
        CpuSet::from_str("0,1,2,").expect_err("parse should have failed");
    }

    #[test]
    fn parse_cpu_affinity_global() {
        assert_eq!(
            parse_cpu_affinity("0,5-7,9").expect("parse failed"),
            VcpuAffinity::Global(CpuSet::new([0, 5, 6, 7, 9])),
        );
    }

    #[test]
    fn parse_cpu_affinity_per_vcpu_one_to_one() {
        let mut expected_map = BTreeMap::new();
        expected_map.insert(0, CpuSet::new([0]));
        expected_map.insert(1, CpuSet::new([1]));
        expected_map.insert(2, CpuSet::new([2]));
        expected_map.insert(3, CpuSet::new([3]));
        assert_eq!(
            parse_cpu_affinity("0=0:1=1:2=2:3=3").expect("parse failed"),
            VcpuAffinity::PerVcpu(expected_map),
        );
    }

    #[test]
    fn parse_cpu_affinity_per_vcpu_sets() {
        let mut expected_map = BTreeMap::new();
        expected_map.insert(0, CpuSet::new([0, 1, 2]));
        expected_map.insert(1, CpuSet::new([3, 4, 5]));
        expected_map.insert(2, CpuSet::new([6, 7, 8]));
        assert_eq!(
            parse_cpu_affinity("0=0,1,2:1=3-5:2=6,7-8").expect("parse failed"),
            VcpuAffinity::PerVcpu(expected_map),
        );
    }

    #[test]
    fn parse_mem_opts() {
        let res: MemOptions = from_key_values("").unwrap();
        assert_eq!(res.size, None);

        let res: MemOptions = from_key_values("1024").unwrap();
        assert_eq!(res.size, Some(1024));

        let res: MemOptions = from_key_values("size=0x4000").unwrap();
        assert_eq!(res.size, Some(16384));
    }

    #[test]
    fn parse_serial_vaild() {
        parse_serial_options("type=syslog,num=1,console=true,stdin=true")
            .expect("parse should have succeded");
    }

    #[test]
    fn parse_serial_virtio_console_vaild() {
        parse_serial_options("type=syslog,num=5,console=true,stdin=true,hardware=virtio-console")
            .expect("parse should have succeded");
    }

    #[test]
    fn parse_serial_valid_no_num() {
        parse_serial_options("type=syslog").expect("parse should have succeded");
    }

    #[test]
    fn parse_serial_equals_in_value() {
        let parsed = parse_serial_options("type=syslog,path=foo=bar==.log")
            .expect("parse should have succeded");
        assert_eq!(parsed.path, Some(PathBuf::from("foo=bar==.log")));
    }

    #[test]
    fn parse_serial_invalid_type() {
        parse_serial_options("type=wormhole,num=1").expect_err("parse should have failed");
    }

    #[test]
    fn parse_serial_invalid_num_upper() {
        parse_serial_options("type=syslog,num=5").expect_err("parse should have failed");
    }

    #[test]
    fn parse_serial_invalid_num_lower() {
        parse_serial_options("type=syslog,num=0").expect_err("parse should have failed");
    }

    #[test]
    fn parse_serial_virtio_console_invalid_num_lower() {
        parse_serial_options("type=syslog,hardware=virtio-console,num=0")
            .expect_err("parse should have failed");
    }

    #[test]
    fn parse_serial_max_queue_sizes_validation() {
        let parsed =
            parse_serial_options("type=sink,hardware=virtio-console,max-queue-sizes=[128,256]")
                .expect("parse should have succeeded");
        assert_eq!(parsed.max_queue_sizes, Some(vec![128, 256]));

        parse_serial_options("type=sink,hardware=serial,max-queue-sizes=[128,256]")
            .expect_err("expected max-queue-sizes error for serial hardware");
        parse_serial_options("type=sink,hardware=virtio-console,max-queue-sizes=[128]")
            .expect_err("expected max-queue-sizes length error");
        parse_serial_options("type=sink,hardware=virtio-console,max-queue-sizes=[0,256]")
            .expect_err("expected max-queue-sizes power-of-two error for 0");
        parse_serial_options("type=sink,hardware=virtio-console,max-queue-sizes=[3,256]")
            .expect_err("expected max-queue-sizes power-of-two error for 3");
    }

    #[test]
    fn parse_serial_invalid_num_string() {
        parse_serial_options("type=syslog,num=number3").expect_err("parse should have failed");
    }

    #[test]
    fn parse_serial_invalid_option() {
        parse_serial_options("type=syslog,speed=lightspeed").expect_err("parse should have failed");
    }

    #[test]
    fn parse_serial_invalid_two_stdin() {
        assert!(TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &[
                    "--serial",
                    "num=1,type=stdout,stdin=true",
                    "--serial",
                    "num=2,type=stdout,stdin=true"
                ]
            )
            .unwrap()
        )
        .is_err())
    }

    #[test]
    fn parse_serial_pci_address_valid_for_virtio() {
        let parsed =
            parse_serial_options("type=syslog,hardware=virtio-console,pci-address=00:0e.0")
                .expect("parse should have succeded");
        assert_eq!(
            parsed.pci_address,
            Some(PciAddress {
                bus: 0,
                dev: 14,
                func: 0
            })
        );
    }

    #[test]
    fn parse_serial_pci_address_valid_for_legacy_virtio() {
        let parsed =
            parse_serial_options("type=syslog,hardware=legacy-virtio-console,pci-address=00:0e.0")
                .expect("parse should have succeded");
        assert_eq!(
            parsed.pci_address,
            Some(PciAddress {
                bus: 0,
                dev: 14,
                func: 0
            })
        );
    }

    #[test]
    fn parse_serial_pci_address_failed_for_serial() {
        parse_serial_options("type=syslog,hardware=serial,pci-address=00:0e.0")
            .expect_err("expected pci-address error for serial hardware");
    }

    #[test]
    fn parse_serial_pci_address_failed_for_debugcon() {
        parse_serial_options("type=syslog,hardware=debugcon,pci-address=00:0e.0")
            .expect_err("expected pci-address error for debugcon hardware");
    }

    #[test]
    fn parse_serial_multiport_validation() {
        let parsed = parse_serial_options(
            "hardware=virtio-console,multiport,max-ports=2,max-queue-sizes=[128,256,16,16,64,64]",
        )
        .expect("parse should have succeeded");
        assert!(parsed.multiport);
        assert_eq!(parsed.max_ports, Some(2));
        assert_eq!(parsed.max_queue_sizes, Some(vec![128, 256, 16, 16, 64, 64]));

        parse_serial_options("type=sink,hardware=serial,multiport=true")
            .expect_err("expected multiport error for serial hardware");
        parse_serial_options("type=sink,hardware=debugcon,multiport=true")
            .expect_err("expected multiport error for debugcon hardware");
        parse_serial_options("hardware=virtio-console,max-ports=2")
            .expect_err("expected max-ports error without multiport");
        parse_serial_options("hardware=virtio-console,multiport,max-ports=0")
            .expect_err("expected max-ports error for 0");
        parse_serial_options(&format!(
            "hardware=virtio-console,multiport,max-ports={}",
            device_virtio_console::MAX_MULTIPORT_PORTS + 1
        ))
        .expect_err("expected max-ports error above the limit");
        parse_serial_options("hardware=virtio-console,multiport,max-queue-sizes=[3,256,16,16]")
            .expect_err("expected max-queue-sizes power-of-two error");
        // Port options belong on --virtio-console-port.
        for port_option in [
            "type=stdout",
            "path=/some/path",
            "input=/some/input",
            "name=port0",
            "console",
            "stdin",
        ] {
            parse_serial_options(&format!("hardware=virtio-console,multiport,{port_option}"))
                .expect_err(port_option);
        }
    }

    #[test]
    fn parse_virtio_console_port() {
        let port = parse_virtio_console_port_options(
            "type=file,path=/out,input=/in,name=port0,console,device-num=2,id=3",
        )
        .expect("parse should have succeeded");
        assert_eq!(port.type_, SerialType::File);
        assert_eq!(port.name.as_deref(), Some("port0"));
        assert!(port.console);
        assert_eq!(port.device_num, Some(2));
        assert_eq!(port.id, Some(3));

        assert!(
            parse_virtio_console_port_options("type=stdout,stdin")
                .unwrap()
                .stdin
        );
        parse_virtio_console_port_options("type=stdout,stdin,input=/in")
            .expect_err("expected stdin and input error");

        // Device options are not port options.
        for option in ["num=2", "multiport", "max-ports=2", "pci-address=00:0e.0"] {
            parse_virtio_console_port_options(&format!("type=sink,{option}")).expect_err(option);
        }
    }

    fn console_modules(config: &Config) -> Vec<&device_virtio_console::VirtioConsoleModule> {
        config
            .virtio_device_modules
            .iter()
            .filter_map(|module| match module {
                AnyVirtioDeviceModule::Console(console_module) => Some(console_module),
                _ => None,
            })
            .collect()
    }

    fn port_names(ports: &[Option<VirtioConsolePortParameters>]) -> Vec<Option<&str>> {
        ports
            .iter()
            .map(|port| port.as_ref().and_then(|port| port.name.as_deref()))
            .collect()
    }

    #[test]
    fn serial_multiport_devices_keep_num_order_and_port_ids() {
        let config = config_from_args(&[
            "--serial",
            "hardware=virtio-console,num=3,multiport,max-ports=4",
            "--serial",
            "type=sink,hardware=virtio-console,num=1,name=standalone",
            "--serial",
            "hardware=virtio-console,num=2,multiport,pci-address=00:0e.0",
            "--virtio-console-port",
            "type=sink,name=c,device-num=3,id=2",
            "--virtio-console-port",
            "type=sink,name=a,device-num=2",
            "--virtio-console-port",
            "type=sink,name=d,device-num=3",
            "--virtio-console-port",
            "type=sink,name=b,device-num=2,console",
            "/dev/null",
        ]);

        let modules = console_modules(&config);
        assert_eq!(modules.len(), 3);
        match modules[0] {
            device_virtio_console::VirtioConsoleModule::Single(p) => {
                assert_eq!(p.name.as_deref(), Some("standalone"));
            }
            _ => panic!("num=1 should be a single-port console"),
        }
        match modules[1] {
            device_virtio_console::VirtioConsoleModule::Multi { device, ports } => {
                assert_eq!(device.num, 2);
                assert!(device.pci_address.is_some());
                // max-ports defaults to the number of ports.
                assert_eq!(port_names(ports), vec![Some("a"), Some("b")]);
                assert!(ports[1].as_ref().unwrap().console);
            }
            _ => panic!("num=2 should be a multiport console"),
        }
        match modules[2] {
            device_virtio_console::VirtioConsoleModule::Multi { device, ports } => {
                assert_eq!(device.num, 3);
                // id=2 is taken first, then the lowest free id; the other ids stay empty.
                assert_eq!(port_names(ports), vec![Some("d"), None, Some("c"), None]);
            }
            _ => panic!("num=3 should be a multiport console"),
        }
    }

    #[test]
    fn serial_multiport_device_without_ports() {
        let config = config_from_args(&[
            "--serial",
            "hardware=virtio-console,num=2,multiport,max-ports=2",
            "/dev/null",
        ]);
        match console_modules(&config)[..] {
            [device_virtio_console::VirtioConsoleModule::Multi { ports, .. }] => {
                assert_eq!(port_names(ports), vec![None, None]);
            }
            _ => panic!("expected one multiport console"),
        }
    }

    #[test]
    fn serial_multiport_port_assignment_errors() {
        let try_config = |args: &[&str]| {
            let mut args = args.to_vec();
            args.push("/dev/null");
            TryInto::<Config>::try_into(
                crate::crosvm::cmdline::RunCommand::from_args(&[], &args).unwrap(),
            )
        };
        let cases: &[(&[&str], &str)] = &[
            (
                &["--serial", "hardware=virtio-console,num=2,multiport"],
                "needs max-ports",
            ),
            (&["--virtio-console-port", "type=sink"], "needs device-num"),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport,max-ports=1",
                    "--serial",
                    "type=sink,hardware=virtio-console,num=3",
                    "--virtio-console-port",
                    "type=sink,device-num=3",
                ],
                "device-num=3 is not a multiport",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport,max-ports=1",
                    "--serial",
                    "hardware=virtio-console,num=3,multiport,max-ports=1",
                    "--virtio-console-port",
                    "type=sink",
                ],
                "needs device-num",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport,max-ports=2",
                    "--virtio-console-port",
                    "type=sink,id=2",
                ],
                "is not less than max-ports",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport",
                    "--virtio-console-port",
                    "type=sink,id=0",
                    "--virtio-console-port",
                    "type=sink,id=0",
                ],
                "more than one port with id=0",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport,max-ports=1",
                    "--virtio-console-port",
                    "type=sink",
                    "--virtio-console-port",
                    "type=sink",
                ],
                "more ports than max-ports",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport,max-ports=2,max-queue-sizes=[256,256,32,32]",
                ],
                "must have 6 entries",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport",
                    "--virtio-console-port",
                    "type=sink,stdin",
                    "--virtio-console-port",
                    "type=sink,stdin",
                ],
                "can use stdin",
            ),
            (
                &[
                    "--serial",
                    "type=stdout,hardware=serial,num=1,console,stdin",
                    "--serial",
                    "hardware=virtio-console,num=2,multiport",
                    "--virtio-console-port",
                    "type=sink,stdin",
                ],
                "can use stdin",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport",
                    "--virtio-console-port",
                    "type=sink,id=4294967295",
                ],
                "has more than",
            ),
            (
                &[
                    "--serial",
                    "hardware=virtio-console,num=2,multiport",
                    "--virtio-console-port",
                    "type=sink,name=dup",
                    "--virtio-console-port",
                    "type=sink,name=dup",
                ],
                "duplicate virtio-console port name dup",
            ),
        ];
        for (args, expected) in cases {
            match try_config(args) {
                Ok(_) => panic!("{args:?} should fail with {expected:?}"),
                Err(e) => assert!(e.contains(expected), "{args:?}: {e}"),
            }
        }

        // Only port names reach the guest, so a single-port console may reuse one.
        assert!(try_config(&[
            "--serial",
            "type=sink,hardware=virtio-console,num=1,name=same",
            "--serial",
            "hardware=virtio-console,num=2,multiport",
            "--virtio-console-port",
            "type=sink,name=same",
        ])
        .is_ok());
    }

    #[test]
    fn serial_multiport_stdin_disables_default_com1_stdin() {
        let com1_stdin = |port_arg: &str| {
            let cfg = config_from_args(&[
                "--serial",
                "hardware=virtio-console,multiport",
                "--virtio-console-port",
                port_arg,
                "/dev/null",
            ]);
            let com1 = &cfg.serial_parameters[&(SerialHardware::Serial, 1)];
            assert_eq!(com1.type_, SerialType::Stdout);
            assert!(com1.console);
            com1.stdin
        };
        assert!(!com1_stdin("type=stdout,stdin"));
        assert!(!com1_stdin("type=stdout,console,stdin"));
        assert!(com1_stdin("type=stdout"));
    }

    #[test]
    fn parse_battery_valid() {
        let bat_config: BatteryConfig = from_key_values("type=goldfish").unwrap();
        assert_eq!(bat_config.type_, BatteryType::Goldfish);
    }

    #[test]
    fn parse_battery_valid_no_type() {
        let bat_config: BatteryConfig = from_key_values("").unwrap();
        assert_eq!(bat_config.type_, BatteryType::Goldfish);
    }

    #[test]
    fn parse_battery_invalid_parameter() {
        from_key_values::<BatteryConfig>("tyep=goldfish").expect_err("parse should have failed");
    }

    #[test]
    fn parse_battery_invalid_type_value() {
        from_key_values::<BatteryConfig>("type=xxx").expect_err("parse should have failed");
    }

    #[test]
    fn parse_irqchip_kernel() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--irqchip", "kernel", "/dev/null"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(
            cfg.irq_chip,
            Some(IrqChipKind::Kernel {
                #[cfg(target_arch = "aarch64")]
                allow_vgic_its: false
            })
        );
    }

    #[test]
    #[cfg(target_arch = "aarch64")]
    fn parse_irqchip_kernel_with_its() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--irqchip", "kernel[allow-vgic-its]", "/dev/null"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(
            cfg.irq_chip,
            Some(IrqChipKind::Kernel {
                allow_vgic_its: true
            })
        );
    }

    #[test]
    fn parse_irqchip_split() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--irqchip", "split", "/dev/null"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(cfg.irq_chip, Some(IrqChipKind::Split));
    }

    #[test]
    fn parse_irqchip_userspace() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--irqchip", "userspace", "/dev/null"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(cfg.irq_chip, Some(IrqChipKind::Userspace));
    }

    #[test]
    fn parse_stub_pci() {
        let params = from_key_values::<StubPciParameters>("0000:01:02.3,vendor=0xfffe,device=0xfffd,class=0xffc1c2,subsystem_vendor=0xfffc,subsystem_device=0xfffb,revision=0xa").unwrap();
        assert_eq!(params.address.bus, 1);
        assert_eq!(params.address.dev, 2);
        assert_eq!(params.address.func, 3);
        assert_eq!(params.vendor, 0xfffe);
        assert_eq!(params.device, 0xfffd);
        assert_eq!(params.class.class as u8, PciClassCode::Other as u8);
        assert_eq!(params.class.subclass, 0xc1);
        assert_eq!(params.class.programming_interface, 0xc2);
        assert_eq!(params.subsystem_vendor, 0xfffc);
        assert_eq!(params.subsystem_device, 0xfffb);
        assert_eq!(params.revision, 0xa);
    }

    #[test]
    fn parse_file_backed_mapping_valid() {
        let params = from_key_values::<FileBackedMappingParameters>(
            "addr=0x1000,size=0x2000,path=/dev/mem,offset=0x3000,rw,sync",
        )
        .unwrap();
        assert_eq!(params.address, 0x1000);
        assert_eq!(params.size, 0x2000);
        assert_eq!(params.path, PathBuf::from("/dev/mem"));
        assert_eq!(params.offset, 0x3000);
        assert!(params.writable);
        assert!(params.sync);
    }

    #[test]
    fn parse_file_backed_mapping_incomplete() {
        assert!(
            from_key_values::<FileBackedMappingParameters>("addr=0x1000,size=0x2000")
                .unwrap_err()
                .contains("missing field `path`")
        );
        assert!(
            from_key_values::<FileBackedMappingParameters>("size=0x2000,path=/dev/mem")
                .unwrap_err()
                .contains("missing field `addr`")
        );
        assert!(
            from_key_values::<FileBackedMappingParameters>("addr=0x1000,path=/dev/mem")
                .unwrap_err()
                .contains("missing field `size`")
        );
    }

    #[test]
    fn parse_file_backed_mapping_unaligned_addr() {
        let mut params =
            from_key_values::<FileBackedMappingParameters>("addr=0x1001,size=0x2000,path=/dev/mem")
                .unwrap();
        assert!(validate_file_backed_mapping(&mut params)
            .unwrap_err()
            .contains("aligned"));
    }
    #[test]
    fn parse_file_backed_mapping_unaligned_size() {
        let mut params =
            from_key_values::<FileBackedMappingParameters>("addr=0x1000,size=0x2001,path=/dev/mem")
                .unwrap();
        assert!(validate_file_backed_mapping(&mut params)
            .unwrap_err()
            .contains("aligned"));
    }

    #[test]
    fn parse_file_backed_mapping_align() {
        let addr = pagesize() as u64 * 3 + 42;
        let size = pagesize() as u64 - 0xf;
        let mut params = from_key_values::<FileBackedMappingParameters>(&format!(
            "addr={addr},size={size},path=/dev/mem,align",
        ))
        .unwrap();
        assert_eq!(params.address, addr);
        assert_eq!(params.size, size);
        validate_file_backed_mapping(&mut params).unwrap();
        assert_eq!(params.address, pagesize() as u64 * 3);
        assert_eq!(params.size, pagesize() as u64 * 2);
    }

    #[test]
    fn parse_fw_cfg_valid_path() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--fw-cfg", "name=bar,path=data.bin", "/dev/null"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(cfg.fw_cfg_parameters.len(), 1);
        assert_eq!(cfg.fw_cfg_parameters[0].name, "bar".to_string());
        assert_eq!(cfg.fw_cfg_parameters[0].string, None);
        assert_eq!(cfg.fw_cfg_parameters[0].path, Some("data.bin".into()));
    }

    #[test]
    fn parse_fw_cfg_valid_string() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--fw-cfg", "name=bar,string=foo", "/dev/null"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(cfg.fw_cfg_parameters.len(), 1);
        assert_eq!(cfg.fw_cfg_parameters[0].name, "bar".to_string());
        assert_eq!(cfg.fw_cfg_parameters[0].string, Some("foo".to_string()));
        assert_eq!(cfg.fw_cfg_parameters[0].path, None);
    }

    #[test]
    fn parse_dtbo() {
        let cfg: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--device-tree-overlay",
                "/path/to/dtbo1",
                "--device-tree-overlay",
                "/path/to/dtbo2",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        assert_eq!(cfg.device_tree_overlay.len(), 2);
        for (opt, p) in cfg
            .device_tree_overlay
            .into_iter()
            .zip(["/path/to/dtbo1", "/path/to/dtbo2"])
        {
            assert_eq!(opt.path, PathBuf::from(p));
            assert!(opt.select_symbols.is_none());
        }
    }

    #[test]
    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn parse_dtbo_filtered() {
        let cfg: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--vfio",
                "/path/to/dev",
                "--device-tree-overlay",
                "/path/to/dtbo1,select-symbols=[mydev]",
                "--device-tree-overlay",
                "/path/to/dtbo2,select-symbols=[mydev]",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        assert_eq!(cfg.device_tree_overlay.len(), 2);
        for (opt, p) in cfg
            .device_tree_overlay
            .into_iter()
            .zip(["/path/to/dtbo1", "/path/to/dtbo2"])
        {
            assert_eq!(opt.path, PathBuf::from(p));
            assert_eq!(opt.select_symbols, Some(vec!["mydev".to_string()]));
        }
    }

    #[test]
    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn parse_dtbo_legacy_filter() {
        let cfg: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--vfio",
                "/path/to/dev,dt-symbol=mydev",
                "--device-tree-overlay",
                "/path/to/dtbo1,filter",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        assert_eq!(cfg.device_tree_overlay.len(), 1);
        let opt = cfg.device_tree_overlay.first().unwrap();
        assert_eq!(opt.path, PathBuf::from("/path/to/dtbo1"));
        assert_eq!(opt.select_symbols, Some(vec!["mydev".to_string()]));
    }

    #[test]
    #[cfg(any(target_os = "android", target_os = "linux"))]
    fn parse_dtbo_filter_and_select_symbols() {
        let cfg: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--vfio",
                "/path/to/dev,dt-symbol=mydev",
                "--device-tree-overlay",
                "/path/to/dtbo1,filter,select-symbols=[otherdev]",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        assert_eq!(cfg.device_tree_overlay.len(), 1);
        let opt = cfg.device_tree_overlay.first().unwrap();
        assert_eq!(opt.path, PathBuf::from("/path/to/dtbo1"));
        assert_eq!(
            opt.select_symbols,
            Some(vec!["otherdev".to_string(), "mydev".to_string()])
        );
    }

    #[test]
    fn parse_fw_cfg_invalid_no_name() {
        assert!(
            crate::crosvm::cmdline::RunCommand::from_args(&[], &["--fw-cfg", "string=foo",])
                .is_err()
        );
    }

    #[cfg(any(feature = "video-decoder", feature = "video-encoder"))]
    #[test]
    fn parse_video() {
        use devices::virtio::device_constants::video::VideoBackendType;

        #[cfg(feature = "libvda")]
        {
            let params: VideoDeviceConfig = from_key_values("libvda").unwrap();
            assert_eq!(params.backend, VideoBackendType::Libvda);

            let params: VideoDeviceConfig = from_key_values("libvda-vd").unwrap();
            assert_eq!(params.backend, VideoBackendType::LibvdaVd);
        }

        #[cfg(feature = "ffmpeg")]
        {
            let params: VideoDeviceConfig = from_key_values("ffmpeg").unwrap();
            assert_eq!(params.backend, VideoBackendType::Ffmpeg);
        }

        #[cfg(feature = "vaapi")]
        {
            let params: VideoDeviceConfig = from_key_values("vaapi").unwrap();
            assert_eq!(params.backend, VideoBackendType::Vaapi);
        }
    }

    #[test]
    fn parse_vhost_user_option_all_device_types() {
        fn test_device_type(type_string: &str, type_: DeviceType) {
            let vhost_user_arg = format!("{type_string},socket=sock");

            let cfg = TryInto::<Config>::try_into(
                crate::crosvm::cmdline::RunCommand::from_args(
                    &[],
                    &["--vhost-user", &vhost_user_arg, "/dev/null"],
                )
                .unwrap(),
            )
            .unwrap();

            assert_eq!(cfg.vhost_user.len(), 1);
            let vu = &cfg.vhost_user[0];
            assert_eq!(vu.type_, type_);
        }

        test_device_type("net", DeviceType::Net);
        test_device_type("block", DeviceType::Block);
        test_device_type("console", DeviceType::Console);
        test_device_type("rng", DeviceType::Rng);
        test_device_type("balloon", DeviceType::Balloon);
        test_device_type("scsi", DeviceType::Scsi);
        test_device_type("9p", DeviceType::P9);
        test_device_type("gpu", DeviceType::Gpu);
        test_device_type("input", DeviceType::Input);
        test_device_type("vsock", DeviceType::Vsock);
        test_device_type("iommu", DeviceType::Iommu);
        test_device_type("sound", DeviceType::Sound);
        test_device_type("fs", DeviceType::Fs);
        test_device_type("pmem", DeviceType::Pmem);
        test_device_type("mac80211-hwsim", DeviceType::Mac80211HwSim);
        test_device_type("video-encoder", DeviceType::VideoEncoder);
        test_device_type("video-decoder", DeviceType::VideoDecoder);
        test_device_type("scmi", DeviceType::Scmi);
        test_device_type("wl", DeviceType::Wl);
        test_device_type("tpm", DeviceType::Tpm);
        test_device_type("pvclock", DeviceType::Pvclock);
        test_device_type("rtc", DeviceType::Rtc);
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn parse_smbios_uuid() {
        let opt: SmbiosOptions =
            from_key_values("uuid=12e474af-2cc1-49d1-b0e5-d03a3e03ca03").unwrap();
        assert_eq!(
            opt.uuid,
            Some(uuid!("12e474af-2cc1-49d1-b0e5-d03a3e03ca03"))
        );

        from_key_values::<SmbiosOptions>("uuid=zzzz").expect_err("expected error parsing uuid");
    }

    #[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
    #[test]
    fn parse_smbios_and_oem_strings_cmdline() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &[
                    "--smbios",
                    "oem-strings=[key1=val1]",
                    "--oem-strings",
                    "key2=val2",
                    "bzImage",
                ],
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            cfg.smbios.oem_strings,
            vec!["key1=val1".to_string(), "key2=val2".to_string()]
        );
    }

    #[test]
    fn parse_touch_legacy() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--multi-touch", "my_socket:867:5309", "bzImage"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(cfg.virtio_input.len(), 1);
        let multi_touch = cfg
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::MultiTouch { .. }))
            .unwrap();
        assert_eq!(
            *multi_touch,
            InputDeviceOption::MultiTouch {
                path: PathBuf::from("my_socket"),
                width: Some(867),
                height: Some(5309),
                name: None
            }
        );
    }

    #[test]
    fn parse_touch() {
        let cfg = TryInto::<Config>::try_into(
            crate::crosvm::cmdline::RunCommand::from_args(
                &[],
                &["--multi-touch", r"C:\path,width=867,height=5309", "bzImage"],
            )
            .unwrap(),
        )
        .unwrap();

        assert_eq!(cfg.virtio_input.len(), 1);
        let multi_touch = cfg
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::MultiTouch { .. }))
            .unwrap();
        assert_eq!(
            *multi_touch,
            InputDeviceOption::MultiTouch {
                path: PathBuf::from(r"C:\path"),
                width: Some(867),
                height: Some(5309),
                name: None
            }
        );
    }

    #[test]
    fn single_touch_spec_and_track_pad_spec_default_size() {
        let config: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--single-touch",
                "/dev/single-touch-test",
                "--trackpad",
                "/dev/single-touch-test",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        let single_touch = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::SingleTouch { .. }))
            .unwrap();
        let trackpad = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::Trackpad { .. }))
            .unwrap();

        assert_eq!(
            *single_touch,
            InputDeviceOption::SingleTouch {
                path: PathBuf::from("/dev/single-touch-test"),
                width: None,
                height: None,
                name: None
            }
        );
        assert_eq!(
            *trackpad,
            InputDeviceOption::Trackpad {
                path: PathBuf::from("/dev/single-touch-test"),
                width: None,
                height: None,
                name: None
            }
        );
    }

    #[cfg(feature = "gpu")]
    #[test]
    fn single_touch_spec_default_size_from_gpu() {
        let config: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--single-touch",
                "/dev/single-touch-test",
                "--gpu",
                "width=1024,height=768",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        let single_touch = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::SingleTouch { .. }))
            .unwrap();
        assert_eq!(
            *single_touch,
            InputDeviceOption::SingleTouch {
                path: PathBuf::from("/dev/single-touch-test"),
                width: None,
                height: None,
                name: None
            }
        );

        assert_eq!(config.display_input_width, Some(1024));
        assert_eq!(config.display_input_height, Some(768));
    }

    #[test]
    fn single_touch_spec_and_track_pad_spec_with_size() {
        let config: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--single-touch",
                "/dev/single-touch-test:12345:54321",
                "--trackpad",
                "/dev/single-touch-test:5678:9876",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        let single_touch = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::SingleTouch { .. }))
            .unwrap();
        let trackpad = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::Trackpad { .. }))
            .unwrap();

        assert_eq!(
            *single_touch,
            InputDeviceOption::SingleTouch {
                path: PathBuf::from("/dev/single-touch-test"),
                width: Some(12345),
                height: Some(54321),
                name: None
            }
        );
        assert_eq!(
            *trackpad,
            InputDeviceOption::Trackpad {
                path: PathBuf::from("/dev/single-touch-test"),
                width: Some(5678),
                height: Some(9876),
                name: None
            }
        );
    }

    #[cfg(feature = "gpu")]
    #[test]
    fn single_touch_spec_with_size_independent_from_gpu() {
        let config: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &[
                "--single-touch",
                "/dev/single-touch-test:12345:54321",
                "--gpu",
                "width=1024,height=768",
                "/dev/null",
            ],
        )
        .unwrap()
        .try_into()
        .unwrap();

        let single_touch = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::SingleTouch { .. }))
            .unwrap();

        assert_eq!(
            *single_touch,
            InputDeviceOption::SingleTouch {
                path: PathBuf::from("/dev/single-touch-test"),
                width: Some(12345),
                height: Some(54321),
                name: None
            }
        );

        assert_eq!(config.display_input_width, Some(1024));
        assert_eq!(config.display_input_height, Some(768));
    }

    #[test]
    fn virtio_switches() {
        let config: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &["--switches", "/dev/switches-test", "/dev/null"],
        )
        .unwrap()
        .try_into()
        .unwrap();

        let switches = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::Switches { .. }))
            .unwrap();

        assert_eq!(
            *switches,
            InputDeviceOption::Switches {
                path: PathBuf::from("/dev/switches-test")
            }
        );
    }

    #[test]
    fn virtio_rotary() {
        let config: Config = crate::crosvm::cmdline::RunCommand::from_args(
            &[],
            &["--rotary", "/dev/rotary-test", "/dev/null"],
        )
        .unwrap()
        .try_into()
        .unwrap();

        let rotary = config
            .virtio_input
            .iter()
            .find(|input| matches!(input, InputDeviceOption::Rotary { .. }))
            .unwrap();

        assert_eq!(
            *rotary,
            InputDeviceOption::Rotary {
                path: PathBuf::from("/dev/rotary-test")
            }
        );
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn parse_pci_cam() {
        assert_eq!(
            config_from_args(&["--pci", "cam=[start=0x123]", "/dev/null"]).pci_config,
            PciConfig {
                cam: Some(arch::MemoryRegionConfig {
                    start: 0x123,
                    size: None,
                }),
                ..PciConfig::default()
            }
        );
        assert_eq!(
            config_from_args(&["--pci", "cam=[start=0x123,size=0x456]", "/dev/null"]).pci_config,
            PciConfig {
                cam: Some(arch::MemoryRegionConfig {
                    start: 0x123,
                    size: Some(0x456),
                }),
                ..PciConfig::default()
            },
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn parse_pci_ecam() {
        assert_eq!(
            config_from_args(&["--pci", "ecam=[start=0x123]", "/dev/null"]).pci_config,
            PciConfig {
                ecam: Some(arch::MemoryRegionConfig {
                    start: 0x123,
                    size: None,
                }),
                ..PciConfig::default()
            }
        );
        assert_eq!(
            config_from_args(&["--pci", "ecam=[start=0x123,size=0x456]", "/dev/null"]).pci_config,
            PciConfig {
                ecam: Some(arch::MemoryRegionConfig {
                    start: 0x123,
                    size: Some(0x456),
                }),
                ..PciConfig::default()
            },
        );
    }

    #[test]
    fn parse_pci_mem() {
        assert_eq!(
            config_from_args(&["--pci", "mem=[start=0x123]", "/dev/null"]).pci_config,
            PciConfig {
                mem: Some(arch::MemoryRegionConfig {
                    start: 0x123,
                    size: None,
                }),
                ..PciConfig::default()
            }
        );
        assert_eq!(
            config_from_args(&["--pci", "mem=[start=0x123,size=0x456]", "/dev/null"]).pci_config,
            PciConfig {
                mem: Some(arch::MemoryRegionConfig {
                    start: 0x123,
                    size: Some(0x456),
                }),
                ..PciConfig::default()
            },
        );
    }

    #[test]
    fn test_default_vcpu_affinity_map() {
        // Simple 1:1 mapping of vcpu:cpu.
        let affinity = default_vcpu_affinity_map(4, 4, |_| true);
        assert_eq!(affinity.len(), 4);
        assert_eq!(affinity.get(&0), Some(&CpuSet::new([0])));
        assert_eq!(affinity.get(&1), Some(&CpuSet::new([1])));
        assert_eq!(affinity.get(&2), Some(&CpuSet::new([2])));
        assert_eq!(affinity.get(&3), Some(&CpuSet::new([3])));

        // cpu 1 is offline, so skip it when assigning vcpu's.
        let affinity = default_vcpu_affinity_map(3, 4, |id| id != 1);
        assert_eq!(affinity.len(), 3);
        assert_eq!(affinity.get(&0), Some(&CpuSet::new([0])));
        assert_eq!(affinity.get(&1), Some(&CpuSet::new([2])));
        assert_eq!(affinity.get(&2), Some(&CpuSet::new([3])));
    }
}
