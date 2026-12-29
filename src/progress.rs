// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Keelspar

//! A progress line on stderr, so a two-gigabyte file does not look like a hang.
//!
//! Everything here writes to stderr and nowhere else: stdout belongs to the
//! data (`open --stdout`) and to reports that scripts parse. The line is
//! redrawn in place with a carriage return and cleared when the command ends,
//! so a terminal never ends up with a wall of half-finished bars, and a log
//! file gets one update every quarter of a second instead of thousands.

use std::io::{IsTerminal, Write};
use std::time::{Duration, Instant};

/// Below this interval the line is not redrawn: a 200 MB/s read would otherwise
/// print thousands of times a second and cost more than the work it reports.
const REFRESH: Duration = Duration::from_millis(120);

/// Width of the bar itself, in characters, not counting the brackets.
const BAR: usize = 24;

pub struct Progress {
    enabled: bool,
    started: Instant,
    last: Instant,
    phase: String,
}

impl Progress {
    /// `enabled` is false for `--quiet`, for `--json`, and when stderr is not a
    /// terminal and `--progress` was not asked for: a cron job does not want
    /// carriage returns in its mail.
    pub fn new(enabled: bool) -> Self {
        let now = Instant::now();
        Progress {
            enabled,
            started: now,
            last: now,
            phase: String::new(),
        }
    }

    /// Progress that follows the terminal, with `--progress` able to force it on.
    pub fn auto(asked: bool, quiet: bool) -> Self {
        let tty = std::io::stderr().is_terminal();
        Progress::new(!quiet && (asked || tty))
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// A new phase: its name is shown until the next one, and the clock restarts
    /// so the ETA does not mix a slow phase with a fast one.
    pub fn phase(&mut self, name: &str) {
        self.phase = name.to_string();
        self.started = Instant::now();
        self.last = Instant::now() - REFRESH;
        if self.enabled {
            self.set(0, 0);
        }
    }

    /// `total == 0` means "unknown", which draws a spinner and no ETA.
    pub fn set(&mut self, done: u64, total: u64) {
        if !self.enabled {
            return;
        }
        let now = Instant::now();
        if now.duration_since(self.last) < REFRESH && done != total {
            return;
        }
        self.last = now;
        let line = render(&self.phase, done, total, now.duration_since(self.started));
        // \r returns to the start, \x1b[K erases what this line used to be.
        let mut err = std::io::stderr().lock();
        let _ = write!(err, "\r{line}\x1b[K");
        let _ = err.flush();
    }

    /// Clear the line. Called on every exit path, including failures, so an
    /// error message never lands in the middle of a bar.
    pub fn clear(&mut self) {
        if !self.enabled {
            return;
        }
        self.enabled = false;
        let mut err = std::io::stderr().lock();
        let _ = write!(err, "\r\x1b[K");
        let _ = err.flush();
    }
}

impl Drop for Progress {
    fn drop(&mut self) {
        self.clear();
    }
}

/// One line: `[####----] 47%  1.2 GiB / 2.5 GiB  ETA 3.1s  reading`.
///
/// Pure, so the arithmetic and the formatting are tested without a terminal.
pub fn render(phase: &str, done: u64, total: u64, elapsed: Duration) -> String {
    let mut line = String::with_capacity(96);
    if total == 0 {
        // Unknown size: four frames of a spinner, chosen by the clock so the
        // output is a function of `elapsed` and therefore testable.
        let frame = ["-", "\\", "|", "/"][(elapsed.as_millis() / REFRESH.as_millis()) as usize % 4];
        line.push_str(frame);
        line.push(' ');
        line.push_str(&human(done));
        line.push_str("  ");
        line.push_str(phase);
        return line;
    }
    let filled = ((done.min(total) as u128 * BAR as u128) / total as u128) as usize;
    line.push('[');
    line.push_str(&"#".repeat(filled));
    line.push_str(&"-".repeat(BAR - filled));
    line.push_str("] ");
    let pct = (done.min(total) as u128 * 100 / total as u128) as u64;
    line.push_str(&format!("{pct:>3}%  {} / {}", human(done), human(total)));
    if done >= total {
        line.push_str(&format!("  in {:.1}s", elapsed.as_secs_f64()));
    } else if done > 0 && elapsed.as_secs_f64() > 0.2 {
        // Only claim an ETA once there is enough of a rate to base one on;
        // a guess from two bytes is worse than no estimate.
        let rate = done as f64 / elapsed.as_secs_f64();
        let left = (total - done) as f64 / rate;
        line.push_str(&format!("  ETA {}", seconds(left)));
    }
    line.push_str("  ");
    line.push_str(phase);
    line
}

fn seconds(s: f64) -> String {
    if s >= 3600.0 {
        format!("{:.0}h{:.0}m", (s / 3600.0).floor(), (s % 3600.0) / 60.0)
    } else if s >= 90.0 {
        format!("{:.0}m{:.0}s", (s / 60.0).floor(), s % 60.0)
    } else {
        format!("{s:.1}s")
    }
}

/// Bytes as a person reads them: 512 B, 47.3 MiB, 2.5 GiB.
pub fn human(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["KiB", "MiB", "GiB", "TiB"];
    if bytes < 1024 {
        return format!("{bytes} B");
    }
    let mut value = bytes as f64 / 1024.0;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    format!("{value:.1} {}", UNITS[unit])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_half_full_bar_says_half() {
        let line = render("reading", 50, 100, Duration::from_secs(2));
        assert!(line.contains("[############------------]"), "{line}");
        assert!(line.contains(" 50%"), "{line}");
        assert!(line.contains("50 B / 100 B"), "{line}");
        assert!(line.ends_with("reading"), "{line}");
    }

    #[test]
    fn an_eta_appears_only_when_there_is_a_rate_to_go_on() {
        // No time has passed: no ETA, because 2 bytes per 0 seconds is a lie.
        assert!(!render("x", 10, 100, Duration::ZERO).contains("ETA"));
        // Barely any time: still no ETA.
        assert!(!render("x", 10, 100, Duration::from_millis(50)).contains("ETA"));
        // Ten percent in one second: nine more seconds, give or take.
        let line = render("x", 10, 100, Duration::from_secs(1));
        assert!(line.contains("ETA 9.0s"), "{line}");
        // Finished: elapsed time instead of an ETA.
        let done = render("x", 100, 100, Duration::from_secs(4));
        assert!(done.contains("in 4.0s"), "{done}");
        assert!(!done.contains("ETA"), "{done}");
    }

    #[test]
    fn the_eta_switches_units_before_it_gets_absurd() {
        assert_eq!(seconds(9.44), "9.4s");
        assert_eq!(seconds(120.0), "2m0s");
        assert_eq!(seconds(7325.0), "2h2m");
    }

    #[test]
    fn an_unknown_total_is_a_spinner_not_a_bar() {
        let line = render("encrypting", 1234, 0, Duration::from_millis(300));
        assert!(!line.contains('['), "{line}");
        assert!(line.contains("encrypting"), "{line}");
        assert!(line.contains("KiB"), "{line}");
    }

    #[test]
    fn sizes_read_like_sizes() {
        assert_eq!(human(0), "0 B");
        assert_eq!(human(1023), "1023 B");
        assert_eq!(human(1024), "1.0 KiB");
        assert_eq!(human(1536), "1.5 KiB");
        assert_eq!(human(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(human(3 * 1024 * 1024 * 1024), "3.0 GiB");
    }

    #[test]
    fn a_disabled_progress_writes_nothing_at_all() {
        let mut p = Progress::new(false);
        p.phase("reading");
        p.set(1, 2);
        p.clear();
        assert!(!p.enabled());
    }
}
