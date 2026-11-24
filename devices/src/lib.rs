// Copyright 2017 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

#![cfg_attr(windows, allow(unused))]

//! Emulates virtual and hardware devices.

pub mod acpi;
pub mod bat;
mod bus;
#[cfg(feature = "stats")]
mod bus_stats;
pub mod cmos;
#[cfg(target_arch = "x86_64")]
mod debugcon;
pub mod device_module;
mod fw_cfg;
mod i8042;
mod irq_event;
pub mod irqchip;
mod mock;
mod pci;
pub use self::pci::MsixStatus;
mod pflash;
pub mod pl030;
pub mod pmc_virt;
mod power;
pub mod serial;
pub mod serial_device;
mod smccc_trng;
mod suspendable;
mod sys;
#[cfg(any(target_os = "android", target_os = "linux"))]
mod virtcpufreq;
#[cfg(any(target_os = "android", target_os = "linux"))]
mod virtcpufreq_v2;
pub mod virtio;

cfg_if::cfg_if! {
    if #[cfg(target_arch = "x86_64")] {
        mod pit;
        pub use self::pit::{Pit, PitError};
        pub mod tsc;
    }
}

use std::sync::Arc;

use anyhow::anyhow;
use anyhow::Context;
use base::debug;
use base::error;
use base::info;
use base::Tube;
use base::TubeError;
use cros_async::AsyncTube;
use cros_async::Executor;
use serde::Deserialize;
use serde::Serialize;
use vm_control::DeviceControlCommand;
use vm_control::DevicesState;
use vm_control::VmResponse;

pub use self::acpi::ACPIPMFixedEvent;
pub use self::acpi::ACPIPMResource;
pub use self::bat::BatteryError;
pub use self::bat::GoldfishBattery;
pub use self::bus::Bus;
pub use self::bus::BusAccessInfo;
pub use self::bus::BusDevice;
pub use self::bus::BusDeviceObj;
pub use self::bus::BusDeviceSync;
pub use self::bus::BusRange;
pub use self::bus::BusResumeDevice;
pub use self::bus::BusType;
pub use self::bus::Error as BusError;
pub use self::bus::HotPlugBus;
pub use self::bus::HotPlugKey;
#[cfg(feature = "stats")]
pub use self::bus_stats::BusStatistics;
#[cfg(target_arch = "x86_64")]
pub use self::debugcon::Debugcon;
pub use self::device_module::VirtioDeviceArgs;
pub use self::device_module::VirtioDeviceModule;
pub use self::fw_cfg::Error as FwCfgError;
pub use self::fw_cfg::FwCfgDevice;
pub use self::fw_cfg::FwCfgItemType;
pub use self::fw_cfg::FwCfgParameters;
pub use self::fw_cfg::FW_CFG_BASE_PORT;
pub use self::fw_cfg::FW_CFG_MAX_FILE_SLOTS;
pub use self::fw_cfg::FW_CFG_WIDTH;
pub use self::i8042::I8042Device;
pub use self::irq_event::IrqEdgeEvent;
pub use self::irq_event::IrqLevelEvent;
pub use self::irqchip::*;
pub use self::mock::MockDevice;
pub use self::pci::BarRange;
pub use self::pci::GpeScope;
#[cfg(feature = "pci-hotplug")]
pub use self::pci::HotPluggable;
#[cfg(feature = "pci-hotplug")]
pub use self::pci::IntxParameter;
pub use self::pci::PciAddress;
pub use self::pci::PciAddressError;
pub use self::pci::PciBarConfiguration;
pub use self::pci::PciBarIndex;
pub use self::pci::PciBarPrefetchable;
pub use self::pci::PciBarRegionType;
pub use self::pci::PciBus;
pub use self::pci::PciCapability;
pub use self::pci::PciClassCode;
pub use self::pci::PciConfigIo;
pub use self::pci::PciConfigMmio;
pub use self::pci::PciDevice;
pub use self::pci::PciDeviceError;
pub use self::pci::PciInterruptPin;
pub use self::pci::PciMmioMapper;
pub use self::pci::PciRoot;
pub use self::pci::PciRootCommand;
pub use self::pci::PciVirtualConfigMmio;
pub use self::pci::PreferredIrq;
pub use self::pci::StubPciDevice;
pub use self::pci::StubPciParameters;
pub use self::pflash::Pflash;
pub use self::pflash::PflashParameters;
pub use self::pl030::Pl030;
pub use self::pmc_virt::VirtualPmc;
pub use self::power::hvc::HvcDevicePowerManager;
pub use self::power::DevicePowerManager;
pub use self::serial::Serial;
pub use self::serial_device::Error as SerialError;
pub use self::serial_device::SerialDevice;
pub use self::serial_device::SerialHardware;
pub use self::serial_device::SerialParameters;
pub use self::serial_device::SerialType;
pub use self::serial_device::VirtioConsolePortParameters;
pub use self::smccc_trng::SmcccTrng;
pub use self::suspendable::DeviceState;
pub use self::suspendable::Suspendable;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub use self::virtcpufreq::VirtCpufreq;
#[cfg(any(target_os = "android", target_os = "linux"))]
pub use self::virtcpufreq_v2::VirtCpufreqV2;
pub use self::virtio::VirtioMmioDevice;
pub use self::virtio::VirtioPciDevice;

cfg_if::cfg_if! {
    if #[cfg(any(target_os = "android", target_os = "linux"))] {
        mod platform;
        mod proxy;
        pub mod vmwdt;
        pub mod vfio;
        #[cfg(feature = "usb")]
        #[macro_use]
        mod register_space;
        #[cfg(feature = "usb")]
        pub mod usb;
        #[cfg(feature = "usb")]
        mod utils;

        pub use self::pci::{
            CoIommuDev, CoIommuParameters, CoIommuUnpinPolicy, PciBridge, PcieDownstreamPort,
            PcieHostPort, PcieRootPort, PcieUpstreamPort, PvPanicCode, PvPanicPciDevice,
            VfioPciDevice,
        };
        pub use self::platform::VfioPlatformDevice;
        pub use self::proxy::ChildProcIntf;
        pub use self::proxy::Error as ProxyError;
        pub use self::proxy::ProxyDevice;
        #[cfg(feature = "usb")]
        pub use self::usb::backend::device_provider::DeviceProvider;
        #[cfg(feature = "usb")]
        pub use self::usb::xhci::xhci_controller::XhciController;
        pub use self::sys::linux::parse_wayland_sock;
        pub use self::vfio::VfioContainer;
        pub use self::vfio::VfioDevice;
        pub use self::vfio::VfioDeviceType;
        pub use self::virtio::vfio_wrapper;

    } else if #[cfg(windows)] {
    } else {
        compile_error!("Unsupported platform");
    }
}

/// Request CoIOMMU to unpin a specific range.
#[derive(Serialize, Deserialize, Debug)]
pub struct UnpinRequest {
    /// The ranges presents (start gfn, count).
    ranges: Vec<(u64, u64)>,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum UnpinResponse {
    Success,
    Failed,
}

#[derive(Copy, Clone, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
pub enum IommuDevType {
    #[serde(rename = "off")]
    #[default]
    NoIommu,
    #[serde(rename = "viommu")]
    VirtioIommu,
    #[serde(rename = "coiommu")]
    CoIommu,
    #[serde(rename = "pkvm-iommu")]
    PkvmPviommu,
}

pub struct PlatformBusResources {
    pub dt_symbol: String,        // DT symbol (label) assigned to the device
    pub regions: Vec<(u64, u64)>, // (start address, size)
    pub irqs: Vec<(u32, u32)>,    // (IRQ number, flags)
    pub iommus: Vec<(IommuDevType, Option<u32>, Vec<u32>)>, // (IOMMU type, IOMMU identifier, IDs)
    pub requires_power_domain: bool,
}

impl PlatformBusResources {
    pub const IRQ_TRIGGER_EDGE: u32 = 1;
    pub const IRQ_TRIGGER_LEVEL: u32 = 4;

    pub fn new(symbol: String) -> Self {
        Self {
            dt_symbol: symbol,
            regions: vec![],
            irqs: vec![],
            iommus: vec![],
            requires_power_domain: false,
        }
    }
}

// Thread that handles commands sent to devices - such as snapshot, sleep, suspend
// Created when the VM is first created, and re-created on resumption of the VM.
pub fn create_devices_worker_thread(
    io_bus: Arc<Bus>,
    mmio_bus: Arc<Bus>,
    device_ctrl_resp: Tube,
) -> std::io::Result<std::thread::JoinHandle<()>> {
    std::thread::Builder::new()
        .name("device_control".to_string())
        .spawn(move || {
            let ex = Executor::new().expect("Failed to create an executor");

            let async_control = AsyncTube::new(&ex, device_ctrl_resp).unwrap();
            match ex.run_until(
                async move { handle_command_tube(async_control, io_bus, mmio_bus).await },
            ) {
                Ok(_) => {}
                Err(e) => {
                    error!("Device control thread exited with error: {}", e);
                }
            };
        })
}

fn sleep_buses(buses: &[&Bus]) -> anyhow::Result<()> {
    for bus in buses {
        bus.sleep_devices()
            .with_context(|| format!("failed to sleep devices on {:?} bus", bus.get_bus_type()))?;
        debug!("Devices slept successfully on {:?} bus", bus.get_bus_type());
    }
    Ok(())
}

fn wake_buses(buses: &[&Bus]) {
    for bus in buses {
        bus.wake_devices()
            .with_context(|| format!("failed to wake devices on {:?} bus", bus.get_bus_type()))
            // Some devices may have slept. Eternally.
            // Recovery - impossible.
            // Shut down VM.
            .expect("VM panicked to avoid unexpected behavior");
        debug!(
            "Devices awoken successfully on {:?} Bus",
            bus.get_bus_type()
        );
    }
}

async fn snapshot_handler(
    snapshot_writer: snapshot::SnapshotWriter,
    buses: &[&Bus],
) -> anyhow::Result<()> {
    for (i, bus) in buses.iter().enumerate() {
        bus.snapshot_devices(&snapshot_writer.add_namespace(&format!("bus{i}"))?)
            .context("failed to snapshot bus devices")?;
        debug!(
            "Devices snapshot successfully for {:?} Bus",
            bus.get_bus_type()
        );
    }
    Ok(())
}

async fn restore_devices(
    snapshot_reader: snapshot::SnapshotReader,
    buses: &[&Bus],
) -> anyhow::Result<()> {
    for (i, bus) in buses.iter().enumerate() {
        bus.restore_devices(&snapshot_reader.namespace(&format!("bus{i}"))?)
            .context("failed to restore bus devices")?;
        debug!(
            "Devices restore successfully for {:?} Bus",
            bus.get_bus_type()
        );
    }
    Ok(())
}

async fn handle_command_tube(
    command_tube: AsyncTube,
    io_bus: Arc<Bus>,
    mmio_bus: Arc<Bus>,
) -> anyhow::Result<()> {
    let buses = &[&*io_bus, &*mmio_bus];

    // We assume devices are awake. This is safe because if the VM starts the
    // sleeping state, run_control will ask us to sleep devices.
    let mut devices_state = DevicesState::Wake;

    loop {
        match command_tube.next().await {
            Ok(command) => {
                match command {
                    DeviceControlCommand::SleepDevices => {
                        if let DevicesState::Wake = devices_state {
                            match sleep_buses(buses) {
                                Ok(()) => {
                                    devices_state = DevicesState::Sleep;
                                }
                                Err(e) => {
                                    error!("failed to sleep: {:#}", e);

                                    // Failing to sleep could mean a single device failing to sleep.
                                    // Wake up devices to resume functionality of the VM.
                                    info!("Attempting to wake devices after failed sleep");
                                    wake_buses(buses);

                                    command_tube
                                        .send(VmResponse::ErrString(e.to_string()))
                                        .await
                                        .context("failed to send response.")?;
                                    continue;
                                }
                            }
                        }
                        command_tube
                            .send(VmResponse::Ok)
                            .await
                            .context("failed to reply to sleep command")?;
                    }
                    DeviceControlCommand::WakeDevices => {
                        if let DevicesState::Sleep = devices_state {
                            wake_buses(buses);
                            devices_state = DevicesState::Wake;
                        }
                        command_tube
                            .send(VmResponse::Ok)
                            .await
                            .context("failed to reply to wake devices request")?;
                    }
                    DeviceControlCommand::SnapshotDevices { snapshot_writer } => {
                        assert!(
                            matches!(devices_state, DevicesState::Sleep),
                            "devices must be sleeping to snapshot"
                        );
                        if let Err(e) = snapshot_handler(snapshot_writer, buses).await {
                            error!("failed to snapshot: {:#}", e);
                            command_tube
                                .send(VmResponse::ErrString(e.to_string()))
                                .await
                                .context("Failed to send response")?;
                            continue;
                        }
                        command_tube
                            .send(VmResponse::Ok)
                            .await
                            .context("Failed to send response")?;
                    }
                    DeviceControlCommand::RestoreDevices { snapshot_reader } => {
                        assert!(
                            matches!(devices_state, DevicesState::Sleep),
                            "devices must be sleeping to restore"
                        );
                        if let Err(e) =
                            restore_devices(snapshot_reader, &[&*io_bus, &*mmio_bus]).await
                        {
                            error!("failed to restore: {:#}", e);
                            command_tube
                                .send(VmResponse::ErrString(e.to_string()))
                                .await
                                .context("Failed to send response")?;
                            continue;
                        }
                        command_tube
                            .send(VmResponse::Ok)
                            .await
                            .context("Failed to send response")?;
                    }
                    DeviceControlCommand::GetDevicesState => {
                        command_tube
                            .send(VmResponse::DevicesState(devices_state.clone()))
                            .await
                            .context("failed to send response")?;
                    }
                    DeviceControlCommand::Exit => {
                        return Ok(());
                    }
                };
            }
            Err(e) => {
                if matches!(e, TubeError::Disconnected) {
                    // Tube disconnected - shut down thread.
                    return Ok(());
                }
                return Err(anyhow!("Failed to receive: {}", e));
            }
        }
    }
}
