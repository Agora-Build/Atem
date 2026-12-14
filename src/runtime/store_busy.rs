//! A host-work store error on a request path is answered `busy`, as always;
//! this writes one rate-limited runtime.log line saying what was read and
//! the error. At most one line per `what` per minute; the next line after a
//! quiet minute carries the count of those suppressed. No ids, no payload.
use std::collections::HashMap;
use std::fmt::Display;
use std::sync::Mutex;
use std::time::Instant;

const WINDOW_MS: u64 = 60_000;

#[derive(Default)]
struct Limiter {
    /// per `what`: when its last line went (ms) and how many were held back since.
    seen: HashMap<&'static str, (u64, u64)>,
}

impl Limiter {
    /// The line to write now, if any.
    fn line(&mut self, what: &'static str, error: &str, now_ms: u64) -> Option<String> {
        let entry = self.seen.entry(what).or_insert((0, 0));
        let first = entry.0 == 0 && entry.1 == 0;
        if !first && now_ms.saturating_sub(entry.0) < WINDOW_MS {
            entry.1 += 1;
            return None;
        }
        let held = entry.1;
        *entry = (now_ms.max(1), 0);
        let more = if held > 0 {
            format!("; {held} more suppressed in the last minute")
        } else {
            String::new()
        };
        Some(format!(
            "atem runtime: host work store: {what} call failed ({error}); answered busy{more}"
        ))
    }
}

static LIMITER: Mutex<Option<(Instant, Limiter)>> = Mutex::new(None);

/// `.map_err(store_busy("launch"))`: the same `busy`, with a line.
pub fn store_busy<E: Display>(what: &'static str) -> impl FnOnce(E) -> &'static str {
    move |error| {
        let line = {
            let mut guard = LIMITER.lock().unwrap_or_else(|p| p.into_inner());
            let (start, limiter) =
                guard.get_or_insert_with(|| (Instant::now(), Limiter::default()));
            // +1 so the first reading is never 0 (0 marks "never logged").
            let now = start.elapsed().as_millis() as u64 + 1;
            limiter.line(what, &error.to_string(), now)
        };
        if let Some(line) = line {
            eprintln!("{line}");
        }
        "busy"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_busy_and_limits_lines() {
        assert_eq!(store_busy("test")("database is locked"), "busy");
        let mut l = Limiter::default();
        let first = l.line("launch", "database is locked", 5).unwrap();
        assert_eq!(
            first,
            "atem runtime: host work store: launch call failed (database is locked); answered busy"
        );
        assert!(l.line("launch", "x", 100).is_none());
        assert!(l.line("launch", "x", 200).is_none());
        // another `what` has its own window
        assert!(l.line("save work", "x", 300).is_some());
        let again = l.line("launch", "boom", 5 + WINDOW_MS).unwrap();
        assert!(
            again.contains("(boom)") && again.ends_with("2 more suppressed in the last minute")
        );
        assert!(l.line("launch", "x", 6 + WINDOW_MS).is_none());
    }
}
