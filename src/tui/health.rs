//! The status row's machine numbers, `C12M43D84`: CPU, memory and disk used,
//! in percent. The frontend runs on the agent's machine, so it reads them
//! itself (`crate::health`).

use crate::health::{HIGH, Reading};
use ratatui::{
    style::{Color, Style},
    text::Span,
};

/// `disk`: of the agent's folder. Always nine columns wide.
pub fn spans(now: &Reading, disk: Option<u8>) -> [Span<'static>; 3] {
    let high = |percent: Option<u8>| percent.is_some_and(|p| p > HIGH);
    let part = |letter: char, percent: Option<u8>, red: bool| {
        let text = percent.map_or_else(
            || format!("{letter}--"),
            |p| format!("{letter}{:02}", p.min(99)),
        );
        if red {
            Span::styled(text, Style::default().fg(Color::Red))
        } else {
            Span::raw(text)
        }
    };
    [
        part('C', now.cpu, now.cpu_long),
        part('M', now.memory, high(now.memory)),
        part('D', disk, high(disk)),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(row: [Span; 3]) -> String {
        row.iter().map(|s| s.content.as_ref()).collect()
    }

    fn reds(row: [Span; 3]) -> Vec<String> {
        row.iter()
            .filter(|s| s.style.fg == Some(Color::Red))
            .map(|s| s.content.to_string())
            .collect()
    }

    fn row(cpu: u8, cpu_long: bool, memory: u8, disk: u8) -> [Span<'static>; 3] {
        let now = Reading {
            cpu: Some(cpu),
            cpu_long,
            memory: Some(memory),
            ..Reading::default()
        };
        spans(&now, Some(disk))
    }

    fn unknown() -> [Span<'static>; 3] {
        spans(&Reading::default(), None)
    }

    #[test]
    fn the_numbers_keep_their_width() {
        assert_eq!(text(row(12, false, 43, 84)), "C12M43D84");
        assert_eq!(text(row(100, false, 7, 100)), "C99M07D99");
        assert_eq!(text(unknown()), "C--M--D--");
    }

    #[test]
    fn red_means_little_memory_or_disk_left_or_a_cpu_busy_for_long() {
        assert!(reds(row(100, false, 90, 90)).is_empty());
        assert_eq!(reds(row(5, false, 91, 91)), ["M91", "D91"]);
        assert_eq!(reds(row(100, false, 100, 0)), ["M99"]);
        assert_eq!(reds(row(100, true, 5, 5)), ["C99"]);
        assert!(reds(unknown()).is_empty());
    }
}
