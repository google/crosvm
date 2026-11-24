// Copyright 2024 The ChromiumOS Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! Virtio console device input handling.

use std::collections::VecDeque;
use std::io::Write;

use base::error;
use base::Event;
use devices::virtio::Queue;

use crate::port::MAX_INPUT_BUFFER_BYTES;

/// Checks for input from `buffer` and transfers it to the receive queue, if any.
///
/// # Arguments
///
/// * `buffer` - Ring buffer providing data to put into the guest
/// * `in_space_evt` - Event signaled when draining frees space below `MAX_INPUT_BUFFER_BYTES`
/// * `receive_queue` - The receive virtio Queue
pub fn process_receive_queue(
    buffer: &mut VecDeque<u8>,
    in_space_evt: &Event,
    receive_queue: &mut Queue,
) {
    let was_full = buffer.len() >= MAX_INPUT_BUFFER_BYTES;
    while let Some(mut desc) = receive_queue.peek() {
        if buffer.is_empty() {
            break;
        }

        let writer = &mut desc.writer;
        while writer.available_bytes() > 0 && !buffer.is_empty() {
            let (buffer_front, buffer_back) = buffer.as_slices();
            let buffer_chunk = if !buffer_front.is_empty() {
                buffer_front
            } else {
                buffer_back
            };
            let written = writer.write(buffer_chunk).unwrap();
            drop(buffer.drain(..written));
        }

        if writer.bytes_written() > 0 {
            let desc = desc.pop();
            receive_queue.add_used(desc);
            receive_queue.trigger_interrupt();
        }
    }
    if was_full && buffer.len() < MAX_INPUT_BUFFER_BYTES {
        if let Err(e) = in_space_evt.signal() {
            error!("failed to signal console input space event: {:#}", e);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use base::EventWaitResult;

    use super::*;
    use crate::tests::TestRxQueue;

    fn signaled(evt: &Event) -> bool {
        matches!(
            evt.wait_timeout(Duration::ZERO).unwrap(),
            EventWaitResult::Signaled
        )
    }

    #[test]
    fn drain_below_cap_signals_in_space_evt() {
        let mut rxq = TestRxQueue::new(4096);
        let in_space_evt = Event::new().unwrap();
        let mut buffer: VecDeque<u8> = (0..MAX_INPUT_BUFFER_BYTES).map(|i| i as u8).collect();

        rxq.offer();
        process_receive_queue(&mut buffer, &in_space_evt, &mut rxq.queue);

        let written = rxq.take_used().expect("descriptor should be used");
        assert_eq!(written, (0..4096).map(|i| i as u8).collect::<Vec<_>>());
        assert_eq!(buffer.len(), MAX_INPUT_BUFFER_BYTES - 4096);
        assert!(signaled(&in_space_evt));
    }

    #[test]
    fn drain_without_full_buffer_does_not_signal() {
        let mut rxq = TestRxQueue::new(4096);
        let in_space_evt = Event::new().unwrap();
        let mut buffer: VecDeque<u8> = vec![7u8; 100].into();

        rxq.offer();
        process_receive_queue(&mut buffer, &in_space_evt, &mut rxq.queue);

        assert_eq!(rxq.take_used(), Some(vec![7u8; 100]));
        assert!(buffer.is_empty());
        assert!(!signaled(&in_space_evt));
    }

    #[test]
    fn full_buffer_without_descriptors_does_not_signal() {
        let mut rxq = TestRxQueue::new(4096);
        let in_space_evt = Event::new().unwrap();
        let mut buffer: VecDeque<u8> = vec![0u8; MAX_INPUT_BUFFER_BYTES].into();

        process_receive_queue(&mut buffer, &in_space_evt, &mut rxq.queue);

        assert_eq!(rxq.take_used(), None);
        assert_eq!(buffer.len(), MAX_INPUT_BUFFER_BYTES);
        assert!(!signaled(&in_space_evt));
    }
}
