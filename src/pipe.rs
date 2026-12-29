// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! A pipe between two threads, for re-encrypting a file through itself.
//!
//! `ksv passwd` has to decrypt and seal at the same time: the container is
//! opened chunk by chunk and written back out under a new key. The obvious
//! implementation — decrypt to a temporary file, then seal that file — is what
//! most tools do, and it is a few lines shorter than this one. It also means a
//! decrypted copy of the user's file exists on disk for as long as the second
//! pass takes, which is precisely the thing this program exists to avoid.
//!
//! So the two halves run in two threads and meet in a bounded channel: one
//! chunk of plaintext in flight, no file, no unbounded buffer. The bounded
//! channel is also the flow control — if the sealer is slow, the opener waits
//! instead of growing a queue of decrypted data in memory.
//!
//! Failure behaviour is the part worth stating: if either side goes away, the
//! other sees a closed channel. The reader reports end of file, the writer
//! reports a broken pipe, and neither blocks forever.

use std::io::{self, Read, Write};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

/// Create a pipe that holds at most `capacity` chunks in flight.
///
/// Four chunks at the default chunk length is 256 KiB of plaintext in memory —
/// enough to keep both threads busy without queueing anything worth stealing.
pub fn pipe(capacity: usize) -> (PipeWriter, PipeReader) {
    let (tx, rx) = sync_channel(capacity.max(1));
    (
        PipeWriter { tx },
        PipeReader {
            rx,
            current: Vec::new(),
            at: 0,
        },
    )
}

/// The writing half: what the opener writes the plaintext into.
pub struct PipeWriter {
    tx: SyncSender<Vec<u8>>,
}

impl Write for PipeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        self.tx
            .send(buf.to_vec())
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "the reader is gone"))?;
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The reading half: what the sealer reads the plaintext from.
pub struct PipeReader {
    rx: Receiver<Vec<u8>>,
    current: Vec<u8>,
    at: usize,
}

impl Read for PipeReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.at == self.current.len() {
            match self.rx.recv() {
                // The writer finished (or died): this is a normal end of file.
                // Whether it ended early is the caller's business — the container
                // headers already say how much plaintext to expect.
                Ok(chunk) => {
                    self.current = chunk;
                    self.at = 0;
                }
                Err(_) => return Ok(0),
            }
        }
        let n = buf.len().min(self.current.len() - self.at);
        buf[..n].copy_from_slice(&self.current[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_megabyte_survives_the_round_trip_in_order() {
        let (mut writer, mut reader) = pipe(2);
        let data: Vec<u8> = (0..1_000_000u32).map(|i| (i % 251) as u8).collect();
        let expected = data.clone();
        let handle = std::thread::spawn(move || {
            writer.write_all(&data).unwrap();
        });
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        handle.join().unwrap();
        assert_eq!(got, expected);
    }

    #[test]
    fn end_of_file_arrives_when_the_writer_is_dropped() {
        let (mut writer, mut reader) = pipe(1);
        writer.write_all(b"tail").unwrap();
        drop(writer);
        let mut got = Vec::new();
        reader.read_to_end(&mut got).unwrap();
        assert_eq!(got, b"tail");
    }

    /// The failure that would hang `passwd`: a reader that walked away must not
    /// leave the writer blocked on a full channel forever.
    #[test]
    fn a_dead_reader_turns_into_a_broken_pipe_not_a_hang() {
        let (mut writer, reader) = pipe(1);
        drop(reader);
        let err = writer.write_all(b"nobody is listening").unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::BrokenPipe);
    }
}
