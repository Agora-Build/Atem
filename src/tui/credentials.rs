//! The Credentials page of the `atem` screen: what `atem cred list` shows
//! from this folder (`creds::cmd::listing`), and asking for one that can't be
//! used here as `atem cred request` does (`creds::cmd::ask`). Both run on a
//! task of their own, one at a time: the screen never waits for them.
use atem_client::credentials::request::why_ok;
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use futures_util::FutureExt;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Text},
    widgets::{Block, Borders, Paragraph, Wrap},
};

use crate::creds::cmd::{self, Listed};
use crate::creds::place::Told;
use crate::creds::read::Failure;

/// What the page has done for it.
#[derive(Debug, PartialEq, Eq)]
enum Work {
    List,
    Ask { reference: String, why: String },
}

/// What came of it.
enum Done {
    /// What there is to say beside the list, and the list.
    Listed(Vec<String>, Result<Listed, Failure>),
    /// The credential asked for, and the open request's id.
    Asked(String, Result<String, Failure>),
}

impl Work {
    async fn run(self) -> Done {
        let mut notes = Vec::new();
        match self {
            Work::List => {
                let listed = cmd::listing(None, Told::default(), &mut notes).await;
                Done::Listed(notes, listed)
            }
            Work::Ask { reference, why } => {
                let asked = cmd::ask(reference.clone(), why, &mut notes).await;
                Done::Asked(reference, asked)
            }
        }
    }
}

#[derive(Default)]
pub struct Page {
    /// What `atem cred list` says, or why there is no list.
    lines: Vec<String>,
    /// Which line is the first of `credentials`' (each has one).
    first: usize,
    credentials: Vec<(String, bool)>,
    selected: usize,
    /// The credential to ask for and the reason as typed so far: none yet, or
    /// one a request takes ([`add`]).
    asking: Option<(String, String)>,
    /// The credentials with a request that went out since the page opened.
    asked: Vec<String>,
    /// What is being done, or why the last request wasn't made.
    said: Option<String>,
    next: Option<Work>,
    task: Option<tokio::task::JoinHandle<Done>>,
}

impl Page {
    pub fn open(&mut self) {
        self.selected = 0;
        self.asked.clear();
        self.read();
    }

    fn busy(&self) -> bool {
        self.next.is_some() || self.task.is_some()
    }

    fn read(&mut self) {
        if !self.busy() {
            self.next = Some(Work::List);
            self.said = Some("Reading\u{2026}".into());
        }
    }

    /// Whether a reason is being typed: every key is its text's then.
    pub fn typing(&self) -> bool {
        self.asking.is_some()
    }

    /// Adds `text` to the reason as one line: split at every character
    /// `why_ok` refuses alone (a space is one), the pieces joined with a space.
    pub fn paste(&mut self, text: &str) {
        if let Some((_, why)) = &mut self.asking {
            let pieces = text.split(|c: char| !why_ok(c.encode_utf8(&mut [0; 4])));
            let pieces: Vec<&str> = pieces.filter(|piece| !piece.is_empty()).collect();
            add(why, &pieces.join(" "));
        }
    }

    /// Does what `key` says on the page; `false` when it isn't the page's.
    pub fn key(&mut self, key: &KeyEvent) -> bool {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if let Some((reference, mut why)) = self.asking.take() {
            match key.code {
                KeyCode::Esc => return true,
                KeyCode::Enter if why_ok(&why) => {
                    self.said = Some(format!("{reference}: asking\u{2026}"));
                    self.next = Some(Work::Ask { reference, why });
                    return true;
                }
                KeyCode::Backspace => {
                    why.pop();
                }
                KeyCode::Char(c) if !ctrl => add(&mut why, c.encode_utf8(&mut [0; 4])),
                _ => {}
            }
            self.asking = Some((reference, why));
            return true;
        }
        let count = self.credentials.len().max(1);
        match key.code {
            KeyCode::Down | KeyCode::Char('j') => self.selected = (self.selected + 1) % count,
            KeyCode::Up | KeyCode::Char('k') => self.selected = (self.selected + count - 1) % count,
            KeyCode::Char('r') if !ctrl => self.read(),
            KeyCode::Enter if !self.busy() => {
                if let Some((reference, false)) = self.credentials.get(self.selected) {
                    self.asking = Some((reference.clone(), String::new()));
                }
            }
            _ => return false,
        }
        true
    }

    /// Takes what a finished task gave, and starts the next one.
    pub fn poll(&mut self) {
        if self.task.as_ref().is_some_and(|task| task.is_finished()) {
            self.said = None;
            if let Some(Ok(done)) = self.task.take().and_then(|task| task.now_or_never()) {
                self.apply(done);
            }
        }
        if self.task.is_none() {
            self.task = self.next.take().map(|work| tokio::spawn(work.run()));
        }
    }

    fn apply(&mut self, done: Done) {
        match done {
            Done::Listed(mut notes, listed) => {
                let listed = listed.unwrap_or_else(|failure| {
                    notes.push(cmd::message(&failure));
                    Listed::default()
                });
                self.lines = notes
                    .iter()
                    .flat_map(|note| note.lines())
                    .map(String::from)
                    .collect();
                self.first = self.lines.len() + 1;
                self.lines.extend(listed.text.lines().map(String::from));
                self.credentials = listed.credentials;
                self.selected = self.selected.min(self.credentials.len().saturating_sub(1));
            }
            Done::Asked(reference, Ok(_)) => self.asked.push(reference),
            Done::Asked(reference, Err(failure)) => {
                self.said = Some(format!("{reference}: {}", cmd::message(&failure)));
            }
        }
    }

    pub fn draw(&self, frame: &mut Frame, area: Rect) {
        let below = match (&self.asking, &self.said) {
            (Some((reference, why)), _) => {
                let title = format!(" Why you need {reference} ");
                Some(boxed(why.as_str().into(), title, Color::Cyan))
            }
            (None, Some(said)) => Some(boxed(said.as_str().into(), String::new(), Color::Gray)),
            (None, None) => None,
        };
        let height = below.as_ref().map_or(0, |b| height(b, area));
        let [list, bottom] =
            Layout::vertical([Constraint::Min(5), Constraint::Length(height as u16)]).areas(area);
        if let Some(below) = below {
            frame.render_widget(below, bottom);
        }
        let (lines, scroll) = self.list(list);
        frame.render_widget(list_box(lines).scroll((scroll as u16, 0)), list);
    }

    /// The list's lines, and how far they are scrolled for the selected
    /// credential to show in `area`; for the last one, the defaults after it
    /// too.
    fn list(&self, area: Rect) -> (Vec<Line<'_>>, usize) {
        let mut lines: Vec<Line> = self.lines.iter().map(|l| Line::raw(l.as_str())).collect();
        if self.credentials.is_empty() {
            return (lines, 0);
        }
        for (line, (reference, here)) in lines[self.first..].iter_mut().zip(&self.credentials) {
            if !here && self.asked.contains(reference) {
                line.push_span("  (asked for, waits in Astation)");
            }
        }
        let row = self.first + self.selected;
        lines[row].style = Style::default()
            .fg(Color::Black)
            .bg(Color::Cyan)
            .add_modifier(Modifier::BOLD);
        let last = self.selected + 1 == self.credentials.len();
        let end = if last { lines.len() } else { row + 1 };
        let height = |lines: &[Line]| height(&list_box(lines.to_vec()), area);
        let below = height(&lines[..end]).saturating_sub(area.height.into());
        let scroll = below.min(height(&lines[..row]).saturating_sub(2));
        (lines, scroll)
    }
}

/// Adds `text` to the reason `why`, up to where a request wouldn't take it.
fn add(why: &mut String, text: &str) {
    for c in text.chars() {
        why.push(c);
        if !why_ok(why) {
            why.pop();
            return;
        }
    }
}

fn boxed(text: Text<'_>, title: String, border: Color) -> Paragraph<'_> {
    let block = Block::default()
        .borders(Borders::ALL)
        .title(title)
        .border_style(Style::default().fg(border));
    Paragraph::new(text).block(block).wrap(Wrap { trim: false })
}

fn list_box(lines: Vec<Line<'_>>) -> Paragraph<'_> {
    let title = " \u{1f511} Credentials ".to_string();
    boxed(lines.into(), title, Color::Green)
}

/// The height of a [`boxed`] text as wide as `area`, its borders counted.
fn height(boxed: &Paragraph<'_>, area: Rect) -> usize {
    boxed.line_count(area.width.saturating_sub(2))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{App, AppMode};
    use crate::creds::lookup_tests::a_listing;

    /// The screen as it is drawn, line by line.
    fn screen(app: &mut App, width: u16, height: u16) -> Vec<String> {
        let backend = ratatui::backend::TestBackend::new(width, height);
        let mut terminal = ratatui::Terminal::new(backend).unwrap();
        terminal
            .draw(|f| crate::tui::draw::draw_ui(f, app))
            .unwrap();
        let cells = terminal.backend().buffer().content();
        cells
            .chunks(width.into())
            .map(|row| row.iter().map(|cell| cell.symbol()).collect())
            .collect()
    }

    /// The lines with `text` on a screen no line of the page is too long for.
    fn with(app: &mut App, text: &str) -> Vec<String> {
        let mut lines = screen(app, 200, 24);
        lines.retain(|line| line.contains(text));
        lines
    }

    fn shows(app: &mut App, text: &str) -> bool {
        !with(app, text).is_empty()
    }

    /// The page with what a read gave.
    fn page(notes: &[&str], listed: Result<Listed, Failure>) -> App {
        let mut app = App::new();
        app.mode = AppMode::Credentials;
        let notes = notes.iter().map(|n| n.to_string()).collect();
        app.credentials.apply(Done::Listed(notes, listed));
        app
    }

    fn press(app: &mut App, code: KeyCode) -> bool {
        app.credentials
            .key(&KeyEvent::new(code, KeyModifiers::NONE))
    }

    fn type_in(app: &mut App, text: &str) {
        for c in text.chars() {
            assert!(press(app, KeyCode::Char(c)));
        }
    }

    /// The page's rows, columns and defaults are the command's, after what
    /// the command says on stderr. Up and down go round the credentials; `q`
    /// and `b` are the screen's.
    #[test]
    fn the_list_is_the_commands() {
        let _profile = crate::test_profile::temp();
        let listed = a_listing();
        let mut app = page(&["this host is locked"], Ok(listed.clone()));
        assert!(shows(&mut app, "this host is locked"));
        assert_eq!(listed.text.lines().count(), 6);
        for line in listed.text.lines() {
            assert!(shows(&mut app, line), "{line}");
        }
        assert!(!shows(&mut app, "sk-"), "a value");
        for (code, selected) in [
            (KeyCode::Up, 3),
            (KeyCode::Down, 0),
            (KeyCode::Char('j'), 1),
            (KeyCode::Char('k'), 0),
        ] {
            assert!(press(&mut app, code));
            assert_eq!(app.credentials.selected, selected, "{code:?}");
        }
        assert!(!press(&mut app, KeyCode::Char('q')));
        assert!(!press(&mut app, KeyCode::Char('b')));
        assert!(press(&mut app, KeyCode::Char('r')));
        assert_eq!(app.credentials.next, Some(Work::List));
        assert!(shows(&mut app, "Reading\u{2026}"));
    }

    /// Enter on a credential that can't be used here asks for the reason, in
    /// which `q` and `b` are letters, and asks for the credential with it.
    /// Its row then says so while the page is open; the row of the same name
    /// that can be used doesn't, and nothing is asked for from that one.
    #[test]
    fn a_request_has_the_reference_and_the_reason() {
        let _profile = crate::test_profile::temp();
        let mut app = page(&[], Ok(a_listing()));
        press(&mut app, KeyCode::Down);
        press(&mut app, KeyCode::Enter);
        assert!(!app.credentials.typing() && !app.credentials.busy());

        press(&mut app, KeyCode::Up);
        press(&mut app, KeyCode::Enter);
        type_in(&mut app, "never mind");
        press(&mut app, KeyCode::Esc);
        assert!(!app.credentials.typing() && !app.credentials.busy());

        press(&mut app, KeyCode::Enter);
        assert!(shows(&mut app, " Why you need OPENAI_API_KEY "));
        type_in(&mut app, "a quick job");
        press(&mut app, KeyCode::Backspace);
        app.credentials.paste("b, twice");
        assert!(shows(&mut app, "a quick job, twice"));
        press(&mut app, KeyCode::Enter);
        let ask = Work::Ask {
            reference: "OPENAI_API_KEY".into(),
            why: "a quick job, twice".into(),
        };
        assert_eq!(app.credentials.next.take(), Some(ask));

        let asked = "(asked for, waits in Astation)";
        assert!(!shows(&mut app, asked));
        let request = Done::Asked("OPENAI_API_KEY".into(), Ok("an id".into()));
        app.credentials.apply(request);
        let marked = with(&mut app, asked);
        assert_eq!(marked.len(), 1);
        assert!(marked[0].contains("The repo's"), "{marked:?}");
        app.credentials.open();
        assert!(!shows(&mut app, asked));
    }

    /// The reason is one a request takes, whatever is typed or pasted: a paste
    /// is one line with no control character, what would make it too long
    /// isn't added, and Enter sends no blank one.
    #[test]
    fn the_reason_is_always_one_a_request_takes() {
        let _profile = crate::test_profile::temp();
        let mut app = page(&[], Ok(a_listing()));
        press(&mut app, KeyCode::Enter);
        type_in(&mut app, " ");
        app.credentials.paste("\r\n \u{200b}");
        press(&mut app, KeyCode::Enter);
        assert!(app.credentials.typing() && !app.credentials.busy());

        app.credentials.paste("a\r\nb\x1b[2J\r");
        let why = |app: &App| app.credentials.asking.as_ref().unwrap().1.clone();
        assert_eq!(why(&app), "a b [2J");
        let drawn = screen(&mut app, 80, 24).concat();
        assert!(drawn.contains("a b [2J") && !drawn.contains(char::is_control));

        // 7 bytes, and 3 for each of these.
        app.credentials.paste(&"\u{8bed}".repeat(90));
        assert_eq!(why(&app).chars().count(), 7 + 83);
        type_in(&mut app, "\u{8bed}x");
        assert!(why(&app).ends_with("\u{8bed}") && why_ok(&why(&app)));
        press(&mut app, KeyCode::Enter);
        assert!(matches!(app.credentials.next, Some(Work::Ask { .. })));
    }

    /// Why a request wasn't made, and why there is no list, in the command's
    /// words.
    #[test]
    fn a_refusal_and_no_list_are_shown() {
        let _profile = crate::test_profile::temp();
        let mut app = page(&[], Ok(a_listing()));
        let denied = Err(Failure::denied("Slack:bot"));
        app.credentials
            .apply(Done::Asked("Slack:bot".into(), denied));
        let why = "Slack:bot: Denied: the owner denied this session's request for Slack:bot";
        assert!(shows(&mut app, why));
        assert!(!shows(&mut app, "(asked for"));

        for (exit, words) in [(5, "Not paired: why"), (4, "Locked: why"), (1, "why")] {
            let mut app = page(&[], Err(Failure::new(exit, "code", "why")));
            assert!(shows(&mut app, words), "{words}");
            press(&mut app, KeyCode::Down);
            press(&mut app, KeyCode::Enter);
            assert!(!app.credentials.typing());
        }
        let mut app = page(&["no credentials"], Ok(Listed::default()));
        assert!(shows(&mut app, "no credentials"));
    }

    /// From the menu, off the UI loop: on a host that isn't paired the list
    /// and a request both say so.
    #[tokio::test]
    async fn a_read_and_a_request_run_on_a_task() {
        let _profile = crate::test_profile::temp();
        let mut app = App::new();
        app.handle_selection().await.unwrap();
        assert!(matches!(app.mode, AppMode::Credentials));
        async fn done(app: &mut App) {
            app.credentials.poll();
            while app.credentials.busy() {
                tokio::task::yield_now().await;
                app.credentials.poll();
            }
        }
        done(&mut app).await;
        assert!(shows(
            &mut app,
            "Not paired: A credential works only on machines paired"
        ));
        app.credentials.next = Some(Work::Ask {
            reference: "KEY".into(),
            why: "Run it".into(),
        });
        done(&mut app).await;
        assert!(shows(
            &mut app,
            "KEY: Not paired: A credential works only on machines paired"
        ));
    }

    /// The selected credential shows whatever the size of the screen, and
    /// with the last one the defaults; a small screen draws too.
    #[test]
    fn it_draws_at_every_size() {
        let _profile = crate::test_profile::temp();
        let names: Vec<String> = (0..40).map(|n| format!("KEY_{n:02}")).collect();
        let rows: String = names
            .iter()
            .map(|name| format!("{name}  -  host dev-2, this host  no  For the tests\n"))
            .collect();
        let listed = Listed {
            text: format!("NAME\n{rows}Default for A: B (this host)\n"),
            credentials: names.iter().map(|name| (name.clone(), false)).collect(),
        };
        let mut app = page(&["a note that is longer than a line"], Ok(listed));
        for name in &names {
            for (width, height) in [(80, 24), (24, 14)] {
                let lines = screen(&mut app, width, height).concat();
                assert!(lines.contains(name.as_str()), "{name} at {width}: {lines}");
            }
            press(&mut app, KeyCode::Down);
        }
        assert!(screen(&mut app, 80, 24).concat().contains("a note that"));
        press(&mut app, KeyCode::Up);
        let last = screen(&mut app, 80, 24).concat();
        assert!(last.contains("Default for A: B (this host)"), "{last}");
        press(&mut app, KeyCode::Enter);
        for typed in [
            "",
            "a reason of some words that is longer than a narrow line",
        ] {
            type_in(&mut app, typed);
            for (width, height) in (1..30).flat_map(|w| (1..14).map(move |h| (w, h))) {
                screen(&mut app, width, height);
            }
        }
    }
}
