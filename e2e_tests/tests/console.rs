// Copyright 2024 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Testing virtio-console multiport feature.

#![cfg(any(target_os = "android", target_os = "linux"))]

use std::ffi::CString;
use std::fs::read_to_string;
use std::fs::OpenOptions;
use std::io::Read;
use std::io::Write;
use std::path::PathBuf;

use base::error;
use base::EventToken;
use base::WaitContext;
use base::WorkerThread;
use fixture::utils::create_vu_console_multiport_config;
use fixture::vhost_user::VhostUserBackend;
use fixture::vm::Config as VmConfig;
use fixture::vm::TestVm;
use tempfile::NamedTempFile;
use tempfile::TempDir;

fn run_vhost_user_console_multiport_test_portname(config: VmConfig) -> anyhow::Result<()> {
    let socket = NamedTempFile::new().unwrap();
    let temp_dir = TempDir::new()?;

    // Prepare 2 virtio-console with only output
    let file_path = vec![
        (temp_dir.path().join("vconsole0.out"), PathBuf::new()),
        (temp_dir.path().join("vconsole1.out"), PathBuf::new()),
    ];
    let vu_config = create_vu_console_multiport_config(socket.path(), file_path.clone());
    let _vu_device = VhostUserBackend::new(vu_config).unwrap();

    let config = config
        .extra_args(vec!["--mem".to_owned(), "512".to_owned()])
        .with_vhost_user("console", socket.path());
    let mut vm = TestVm::new(config).unwrap();

    // mount sysfs to check details
    vm.exec_in_guest("mount -t sysfs sysfs /sys")?;

    // Get portlist
    let result = vm
        .exec_in_guest("ls /sys/class/virtio-ports/")
        .expect("No virtio-ports dir");
    let mut portlist: Vec<&str> = result.stdout.trim_end().split('\n').collect();
    // Remove serial virtio-console created defaultly
    portlist.remove(0);
    for (i, port) in portlist.into_iter().enumerate() {
        let portname = vm
            .exec_in_guest(format!("cat /sys/class/virtio-ports/{port}/name").as_str())
            .expect("Failed to read portname")
            .stdout;
        assert_eq!(portname.trim_end(), format!("port{i}").as_str());
    }
    Ok(())
}

/// Tests vhost-user console device with `crosvm device`.
#[test]
fn vhost_user_console_portname_check() -> anyhow::Result<()> {
    let config = VmConfig::new();
    run_vhost_user_console_multiport_test_portname(config)?;
    Ok(())
}

fn run_vhost_user_console_multiport_test_output(config: VmConfig) -> anyhow::Result<()> {
    let socket = NamedTempFile::new().unwrap();
    let temp_dir = TempDir::new()?;

    // Prepare 2 virtio-console with only output
    let file_path = vec![
        (temp_dir.path().join("vconsole0.out"), PathBuf::new()),
        (temp_dir.path().join("vconsole1.out"), PathBuf::new()),
    ];
    let vu_config = create_vu_console_multiport_config(socket.path(), file_path.clone());
    let _vu_device = VhostUserBackend::new(vu_config).unwrap();

    let config = config
        .extra_args(vec!["--mem".to_owned(), "512".to_owned()])
        .with_vhost_user("console", socket.path());
    let mut vm = TestVm::new(config).unwrap();

    // mount sysfs to check details
    vm.exec_in_guest("mount -t sysfs sysfs /sys")?;

    // Get portlist
    let result = vm
        .exec_in_guest("ls /sys/class/virtio-ports/")
        .expect("No virtio-ports dir");
    let mut portlist: Vec<&str> = result.stdout.trim_end().split('\n').collect();
    // Remove serial virtio-console created defaultly
    portlist.remove(0);

    // Test output flow.
    for (i, port) in portlist.into_iter().enumerate() {
        vm.exec_in_guest(format!("echo \"hello {port}\" > /dev/{port}").as_str())
            .expect("Failed to echo data to port");

        let data = read_to_string(&file_path[i].0).expect("vu-console: read output failed");

        assert_eq!(data.trim(), format!("hello {port}").as_str());
    }
    Ok(())
}

#[test]
fn vhost_user_console_check_output() -> anyhow::Result<()> {
    let config = VmConfig::new();
    run_vhost_user_console_multiport_test_output(config)?;
    Ok(())
}

/// Generate the workthread to monitor input and transmit data to output fifo
///
/// Create fifo according to input and output name.
/// Then spawn a thread to monitor them, simultaneously watch a kill_event to stop thread.
fn generate_workthread_to_monitor_fifo(
    idx: usize,
    infile: PathBuf,
    outfile: PathBuf,
) -> WorkerThread<()> {
    #[derive(EventToken)]
    enum Token {
        InputDataAvailable,
        Kill,
    }
    let cpath_in = CString::new(infile.to_str().unwrap()).unwrap();
    let cpath_out = CString::new(outfile.to_str().unwrap()).unwrap();
    // SAFETY: make two fifos here for monitor thread, path is guaranteed to be valid
    unsafe {
        libc::mkfifo(cpath_in.as_ptr(), 0o777);
        libc::mkfifo(cpath_out.as_ptr(), 0o777);
    }
    WorkerThread::start(format!("monitor_vconsole{idx}"), move |kill_event| {
        let mut tx = OpenOptions::new().write(true).open(outfile).unwrap();
        let mut rx = OpenOptions::new().read(true).open(infile).unwrap();
        let mut msg = vec![0; 256];
        let wait_ctx: WaitContext<Token> = match WaitContext::build_with(&[
            (&rx, Token::InputDataAvailable),
            (&kill_event, Token::Kill),
        ]) {
            Ok(wait_ctx) => wait_ctx,
            Err(e) => {
                error!("failed creating WaitContext: {}", e);
                return;
            }
        };
        'monitor_loop: loop {
            let wait_events = match wait_ctx.wait() {
                Ok(wait_events) => wait_events,
                Err(e) => {
                    error!("failed polling for events: {}", e);
                    break;
                }
            };
            for wait_event in wait_events.iter().filter(|e| e.is_readable) {
                match wait_event.token {
                    Token::InputDataAvailable => {
                        let bytes = rx.read(&mut msg).expect("Failed to read from port");
                        if bytes > 0 {
                            if tx.write_all(&msg.to_ascii_uppercase()[..bytes]).is_err() {
                                break 'monitor_loop;
                            }
                        }
                    }
                    Token::Kill => break 'monitor_loop,
                }
            }
        }
    })
}

/// Tests vhost-user-console input function with multiport feature.
///
/// If we want to test multiport function about input flow,
/// we need to prepare monitor threads for each ports.
/// The purpose of this thread is to get all data from rx queue, and transmit them to tx queue.
/// To increase reliability, monitor thread changes data to uppercase.
///
/// Once monitor threads created, VhostUserBackend for console will work as expected.
fn run_vhost_user_console_multiport_test_input(config: VmConfig) -> anyhow::Result<()> {
    let socket = NamedTempFile::new().unwrap();
    let temp_dir = TempDir::new()?;

    // Prepare 2 virtio-console with both input and output
    let mut file_path = vec![];
    for idx in 0..2 {
        let fifo_name_out = format!("vconsole{idx}.out");
        let fifo_name_in = format!("vconsole{idx}.in");
        file_path.push((
            temp_dir.path().join(fifo_name_out),
            temp_dir.path().join(fifo_name_in),
        ));
    }

    let mut thread_vec = vec![];
    for idx in 0..2 {
        thread_vec.push(generate_workthread_to_monitor_fifo(
            idx,
            (*file_path.get(idx).unwrap().0).to_path_buf(),
            (*file_path.get(idx).unwrap().1).to_path_buf(),
        ));
    }

    let vu_config = create_vu_console_multiport_config(socket.path(), file_path.clone());
    let _vu_device = VhostUserBackend::new(vu_config).unwrap();

    let config = config
        .extra_args(vec!["--mem".to_owned(), "512".to_owned()])
        .with_vhost_user("console", socket.path());
    let mut vm = TestVm::new(config).unwrap();

    // mount sysfs to check details
    vm.exec_in_guest("mount -t sysfs sysfs /sys")?;

    // Get portlist
    let result = vm
        .exec_in_guest("ls /sys/class/virtio-ports/")
        .expect("No virtio-ports dir");
    let mut portlist: Vec<&str> = result.stdout.trim_end().split('\n').collect();
    // Remove serial virtio-console created defaultly
    portlist.remove(0);

    let file_fd = 5;
    // Test input flow.
    for port in portlist.into_iter() {
        // Bind file_fd to operate /dev/vportXpX, then write to fd, finnally read it.
        let result = vm
            .exec_in_guest(
                format!(
                    "exec {file_fd}<>/dev/{port} && echo \"hello {port}\" >&{file_fd} && head -1 <&{file_fd}"
                )
                .as_str(),
            )
            .expect("Failed to echo data to port")
            .stdout;
        // Close this fd
        vm.exec_in_guest(format!("exec {file_fd}>&-").as_str())
            .expect("Failed to close device fd");
        // In monitor thread, tx message will change to uppercase
        assert_eq!(
            result.trim_end(),
            format!("hello {port}").to_uppercase().as_str()
        );
    }
    for handler in thread_vec.into_iter() {
        handler.stop();
    }
    Ok(())
}

#[test]
fn vhost_user_console_check_input() -> anyhow::Result<()> {
    let config = VmConfig::new();
    run_vhost_user_console_multiport_test_input(config)?;
    Ok(())
}

/// Lists `(device, name)` pairs for every named virtio-console port in the guest.
fn named_virtio_ports(vm: &mut TestVm) -> anyhow::Result<Vec<(String, String)>> {
    let out = vm.exec_in_guest(
        "for p in /sys/class/virtio-ports/*; do \
            [ -f \"$p/name\" ] && echo \"$(basename \"$p\") $(cat \"$p/name\")\"; \
         done; true",
    )?;
    Ok(out
        .stdout
        .lines()
        .filter_map(|l| l.split_once(' '))
        .map(|(dev, name)| (dev.to_string(), name.to_string()))
        .collect())
}

/// Tests a built-in multiport virtio-console device: its `--virtio-console-port` ports keep their
/// IDs (leaving unused IDs empty), expose their names in sysfs, and carry data in both directions.
fn run_builtin_console_multiport_test(config: VmConfig) -> anyhow::Result<()> {
    let temp_dir = TempDir::new()?;
    // Port ID 1 is left unused.
    let ports = [("port0", 0), ("port2", 2)];

    let mut extra_args = vec![
        "--mem".to_owned(),
        "512".to_owned(),
        "--serial".to_owned(),
        "hardware=virtio-console,num=2,multiport,max-ports=3".to_owned(),
    ];
    let mut monitors = vec![];
    for (idx, (name, id)) in ports.iter().enumerate() {
        let out_fifo = temp_dir.path().join(format!("{name}.out"));
        let in_fifo = temp_dir.path().join(format!("{name}.in"));
        monitors.push(generate_workthread_to_monitor_fifo(
            idx,
            out_fifo.clone(),
            in_fifo.clone(),
        ));
        extra_args.push("--virtio-console-port".to_owned());
        extra_args.push(format!(
            "type=file,name={name},id={id},path={},input={}",
            out_fifo.display(),
            in_fifo.display(),
        ));
    }

    let mut vm = TestVm::new(config.extra_args(extra_args)).unwrap();
    vm.exec_in_guest("mount -t sysfs sysfs /sys")?;

    let named_ports = named_virtio_ports(&mut vm)?;
    let devs: Vec<&str> = ports
        .iter()
        .map(|(name, _)| {
            named_ports
                .iter()
                .find(|(_, n)| n == name)
                .map(|(dev, _)| dev.as_str())
                .unwrap_or_else(|| panic!("port {name} not found in {named_ports:?}"))
        })
        .collect();
    // Both ports are on one device, vport<D>p<ID>, and port ID 1 does not exist.
    let split = |dev: &str| {
        dev.rsplit_once('p')
            .map(|(d, id)| (d.to_string(), id.to_string()))
            .unwrap()
    };
    let (device0, id0) = split(devs[0]);
    let (device2, id2) = split(devs[1]);
    assert_eq!(device0, device2, "{named_ports:?}");
    assert_eq!((id0.as_str(), id2.as_str()), ("0", "2"), "{named_ports:?}");
    let port1 = vm
        .exec_in_guest(&format!(
            "test -e /sys/class/virtio-ports/{device0}p1 && echo present || echo absent"
        ))?
        .stdout;
    assert_eq!(port1.trim_end(), "absent", "{named_ports:?}");

    let file_fd = 5;
    for ((name, _), dev) in ports.iter().zip(devs) {
        let result = vm
            .exec_in_guest(&format!(
                "exec {file_fd}<>/dev/{dev} && echo \"hello {name}\" >&{file_fd} \
                 && head -1 <&{file_fd}"
            ))?
            .stdout;
        vm.exec_in_guest(&format!("exec {file_fd}>&-"))?;
        assert_eq!(result.trim_end(), format!("hello {name}").to_uppercase());
    }

    for monitor in monitors {
        monitor.stop();
    }
    Ok(())
}

#[test]
fn builtin_console_multiport_names_and_io() -> anyhow::Result<()> {
    run_builtin_console_multiport_test(VmConfig::new())
}

/// Tests that host input written to a multiport data port before guest userspace opens
/// `/dev/vport*` (and again while the port is closed between opens) is buffered rather than
/// discarded by the guest kernel's `virtio_console` driver.
#[test]
fn builtin_console_multiport_buffers_before_guest_open() -> anyhow::Result<()> {
    let temp_dir = TempDir::new()?;
    let out_file = temp_dir.path().join("early.out");
    let in_fifo = temp_dir.path().join("early.in");
    let cpath = CString::new(in_fifo.to_str().unwrap()).unwrap();
    // SAFETY: `cpath` is a valid NUL-terminated path in a temporary directory.
    assert_eq!(unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) }, 0);

    // Open read+write on the host so writing does not block and crosvm does not observe EOF.
    let mut host_in = OpenOptions::new().read(true).write(true).open(&in_fifo)?;
    host_in.write_all(b"before-open\n")?;
    host_in.flush()?;

    let extra_args = vec![
        "--mem".to_owned(),
        "512".to_owned(),
        "--serial".to_owned(),
        "hardware=virtio-console,num=2,multiport,max-ports=1".to_owned(),
        "--virtio-console-port".to_owned(),
        format!(
            "type=file,name=early,id=0,path={},input={}",
            out_file.display(),
            in_fifo.display(),
        ),
    ];

    let mut vm = TestVm::new(VmConfig::new().extra_args(extra_args)).unwrap();
    vm.exec_in_guest("mount -t sysfs sysfs /sys")?;

    let named_ports = named_virtio_ports(&mut vm)?;
    let dev = named_ports
        .iter()
        .find(|(_, name)| name == "early")
        .map(|(dev, _)| dev.as_str())
        .unwrap_or_else(|| panic!("port early not found in {named_ports:?}"));

    // First open must receive the line written before the guest opened the port.
    let first = vm.exec_in_guest(&format!("head -1 /dev/{dev}"))?.stdout;
    assert_eq!(first.trim_end(), "before-open");

    // Now the guest has closed the port (sending PORT_OPEN(0)). Write a second line while the
    // port is closed and confirm a subsequent open still receives it.
    host_in.write_all(b"after-reopen\n")?;
    host_in.flush()?;
    std::thread::sleep(std::time::Duration::from_millis(50));

    let second = vm.exec_in_guest(&format!("head -1 /dev/{dev}"))?.stdout;
    assert_eq!(second.trim_end(), "after-reopen");
    Ok(())
}
