// Copyright 2024 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! virtio-console and vhost-user-console device shared backend implementation

use base::RawDescriptor;
use data_model::Le32;
use devices::virtio::base_features;
use devices::virtio::copy_config;
use devices::virtio::device_constants::console::virtio_console_config;
use devices::virtio::device_constants::console::VIRTIO_CONSOLE_F_MULTIPORT;
use devices::virtio::Queue;
use hypervisor::ProtectionType;
use serde::Deserialize;
use serde::Serialize;
use zerocopy::IntoBytes;

use crate::port::ConsolePort;
use crate::port::ConsolePortSnapshot;
use crate::worker::WorkerHandle;
use crate::worker::WorkerPort;

pub struct ConsoleDevice {
    avail_features: u64,
    acked_features: u64,
    /// Ports indexed by port ID. A `None` slot is never advertised to the driver.
    pub(crate) ports: Vec<Option<ConsolePort>>,
    worker: Option<WorkerHandle>,
}

#[derive(Serialize, Deserialize)]
pub struct ConsoleSnapshot {
    avail_features: u64,
    acked_features: u64,
    pub(super) ports: Vec<Option<ConsolePortSnapshot>>,
}

impl ConsoleDevice {
    /// Create a console device that does not support the multiport feature.
    pub fn new_single_port(protection_type: ProtectionType, port: ConsolePort) -> ConsoleDevice {
        ConsoleDevice {
            avail_features: base_features(protection_type),
            acked_features: 0,
            ports: vec![Some(port)],
            worker: None,
        }
    }

    /// Create a console device with the multiport feature enabled.
    ///
    /// `ports` is indexed by port ID and its length is `max_nr_ports`. `None` slots are left
    /// unused.
    pub fn new_multi_port(
        protection_type: ProtectionType,
        ports: Vec<Option<ConsolePort>>,
    ) -> ConsoleDevice {
        // The port 0 queues always exist, so `max_nr_ports` must be at least 1.
        assert!(!ports.is_empty());

        let avail_features = base_features(protection_type) | (1 << VIRTIO_CONSOLE_F_MULTIPORT);

        ConsoleDevice {
            avail_features,
            acked_features: 0,
            ports,
            worker: None,
        }
    }

    fn acked_multiport(&self) -> bool {
        self.acked_features & (1 << VIRTIO_CONSOLE_F_MULTIPORT) != 0
    }

    pub fn features(&self) -> u64 {
        self.avail_features
    }

    pub fn ack_features(&mut self, value: u64) {
        self.acked_features |= value & self.avail_features;
        for port in self.ports.iter().flatten() {
            port.set_multiport(self.acked_multiport());
        }
    }

    pub fn max_ports(&self) -> usize {
        self.ports.len()
    }

    /// Returns the maximum number of queues supported by this device.
    pub fn max_queues(&self) -> usize {
        // The port 0 receive and transmit queues always exist;
        // other queues only exist if VIRTIO_CONSOLE_F_MULTIPORT is set.
        let num_queues = self.ports.len().max(1);
        if self.avail_features & (1 << VIRTIO_CONSOLE_F_MULTIPORT) != 0 {
            // Each port has two queues (tx & rx), plus 2 for control receiveq and transmitq.
            num_queues * 2 + 2
        } else {
            // port0 receiveq + transmitq
            2
        }
    }

    pub fn read_config(&self, offset: u64, data: &mut [u8]) {
        let max_nr_ports = self.max_ports();
        let config = virtio_console_config {
            max_nr_ports: Le32::from(max_nr_ports as u32),
            ..Default::default()
        };
        copy_config(data, 0, config.as_bytes(), offset);
    }

    pub fn keep_rds(&self) -> Vec<RawDescriptor> {
        self.ports
            .iter()
            .flatten()
            .flat_map(ConsolePort::keep_rds)
            .collect()
    }

    fn ensure_worker_started(&mut self) -> &mut WorkerHandle {
        self.worker.get_or_insert_with(|| {
            let ports = self
                .ports
                .iter_mut()
                .map(|port| port.as_mut().map(WorkerPort::from_console_port))
                .collect();
            WorkerHandle::new(ports).expect("failed to create console worker")
        })
    }

    fn ensure_worker_stopped(&mut self) {
        if let Some(worker) = self.worker.take() {
            let ports = worker.stop();
            for (worker_port, port) in ports.into_iter().zip(self.ports.iter_mut()) {
                if let (Some(worker_port), Some(port)) = (worker_port, port) {
                    worker_port.into_console_port(port);
                }
            }
        }
    }

    pub fn start_queue(&mut self, idx: usize, queue: Queue) -> anyhow::Result<()> {
        let worker = self.ensure_worker_started();
        worker.start_queue(idx, queue)
    }

    pub fn stop_queue(&mut self, idx: usize) -> anyhow::Result<Option<Queue>> {
        match self.worker.as_mut() {
            Some(worker) => worker.stop_queue(idx),
            None => Ok(None),
        }
    }

    pub fn reset(&mut self) -> anyhow::Result<()> {
        for idx in 0..self.max_queues() {
            let _ = self.stop_queue(idx);
        }
        self.ensure_worker_stopped();
        self.acked_features = 0;
        for port in self.ports.iter().flatten() {
            port.set_multiport(false);
            port.set_port_open(false);
        }
        Ok(())
    }

    pub fn start_input_threads(&mut self) {
        for port in self.ports.iter_mut().flatten() {
            port.start_input_thread();
        }
    }

    pub fn stop_input_threads(&mut self) {
        for port in self.ports.iter_mut().flatten() {
            port.stop_input_thread();
        }
    }

    pub fn snapshot(&mut self) -> anyhow::Result<ConsoleSnapshot> {
        let ports = self
            .ports
            .iter_mut()
            .map(|port| port.as_mut().map(ConsolePort::snapshot))
            .collect();

        Ok(ConsoleSnapshot {
            avail_features: self.avail_features,
            acked_features: self.acked_features,
            ports,
        })
    }

    pub fn restore(&mut self, snap: &ConsoleSnapshot) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.avail_features == snap.avail_features,
            "Virtio console incorrect features for restore: Expected: {}, Actual: {}",
            self.avail_features,
            snap.avail_features,
        );
        anyhow::ensure!(
            snap.acked_features & !self.avail_features == 0,
            "Virtio console unexpected acked features for restore: Avail: {:#x}, Acked: {:#x}",
            self.avail_features,
            snap.acked_features,
        );
        anyhow::ensure!(
            self.ports.len() == snap.ports.len(),
            "Virtio console incorrect port count for restore: Expected: {}, Actual: {}",
            self.ports.len(),
            snap.ports.len(),
        );
        for (id, (port, port_snap)) in self.ports.iter().zip(snap.ports.iter()).enumerate() {
            anyhow::ensure!(
                port.is_some() == port_snap.is_some(),
                "Virtio console port {id} occupancy mismatch for restore: Expected: {}, Actual: {}",
                port.is_some(),
                port_snap.is_some(),
            );
        }

        self.acked_features = snap.acked_features;
        let multiport = self.acked_multiport();
        for (port, port_snap) in self.ports.iter_mut().zip(snap.ports.iter()) {
            if let (Some(port), Some(port_snap)) = (port, port_snap) {
                port.set_multiport(multiport);
                port.restore(port_snap);
            }
        }

        Ok(())
    }
}
