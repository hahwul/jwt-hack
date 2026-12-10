use std::io::{self, IsTerminal};
use std::path::PathBuf;
use std::sync::mpsc;

use crossterm::{
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen},
};
use ratatui::{backend::CrosstermBackend, text::Text, Terminal};

use crate::utils;

mod capture;
pub mod completion;
mod history;
mod ui;

use completion::CompletionState;
use history::History;

/// Session state maintained across shell commands
pub struct Session {
    pub token: Option<String>,
    pub secret: Option<String>,
    pub algorithm: String,
    pub private_key: Option<PathBuf>,
    pub wordlist: Option<PathBuf>,
}

impl Default for Session {
    fn default() -> Self {
        Self {
            token: None,
            secret: None,
            algorithm: "HS256".to_string(),
            private_key: None,
            wordlist: None,
        }
    }
}

impl Clone for Session {
    fn clone(&self) -> Self {
        Self {
            token: self.token.clone(),
            secret: self.secret.clone(),
            algorithm: self.algorithm.clone(),
            private_key: self.private_key.clone(),
            wordlist: self.wordlist.clone(),
        }
    }
}

impl Session {
    pub fn prompt(&self) -> String {
        let token_indicator = if self.token.is_some() { "JWT" } else { "---" };
        format!("jwt-hack({})[{}]> ", self.algorithm, token_indicator)
    }
}

/// App mode
pub enum AppMode {
    Normal,
    Completing(CompletionState),
}

/// Main application state
pub struct App {
    pub session: Session,
    pub input: String,
    pub cursor_position: usize,
    input_scroll: usize,
    pub output_lines: Text<'static>,
    rows_from_bottom: u16,
    output_height: u16,
    max_scroll: u16,
    pub history: History,
    history_draft: Option<(String, usize)>,
    pub mode: AppMode,
    pub should_quit: bool,
}

/// Upper bound on retained shell output lines (see [`App::enforce_output_cap`]).
const MAX_OUTPUT_LINES: usize = 5000;

impl App {
    fn new() -> Self {
        Self {
            session: Session::default(),
            input: String::new(),
            cursor_position: 0,
            input_scroll: 0,
            output_lines: Text::default(),
            rows_from_bottom: 0,
            output_height: 0,
            max_scroll: 0,
            history: History::new(1000),
            history_draft: None,
            mode: AppMode::Normal,
            should_quit: false,
        }
    }

    /// Add a styled Text block to the output area
    fn push_output(&mut self, text: Text<'static>) {
        for line in text.lines {
            self.output_lines.lines.push(line);
        }
        self.scroll_to_bottom();
    }

    /// Add a plain string line to output
    fn push_output_raw(&mut self, s: &str) {
        for line in s.lines() {
            self.output_lines
                .lines
                .push(ratatui::text::Line::raw(format!("  {line}")));
        }
        self.scroll_to_bottom();
    }

    /// Add a command echo line (shows what the user typed)
    fn push_command_echo(&mut self, cmd: &str) {
        use ratatui::style::{Color, Style};
        use ratatui::text::{Line, Span};

        self.output_lines.lines.push(Line::from(vec![
            Span::styled("  > ", Style::default().fg(Color::DarkGray)),
            Span::styled(cmd.to_string(), Style::default().fg(Color::White)),
        ]));
    }

    /// Add a success message to output
    fn push_success(&mut self, msg: &str) {
        use ratatui::style::{Color, Style};
        use ratatui::text::{Line, Span};

        self.output_lines.lines.push(Line::from(vec![
            Span::styled("  ✓ ", Style::default().fg(Color::Green)),
            Span::styled(msg.to_string(), Style::default().fg(Color::White)),
        ]));
        self.scroll_to_bottom();
    }

    /// Add an error message to output
    fn push_error(&mut self, msg: &str) {
        use ratatui::style::{Color, Style};
        use ratatui::text::{Line, Span};

        self.output_lines.lines.push(Line::from(vec![
            Span::styled("  ✗ ", Style::default().fg(Color::Red)),
            Span::styled(msg.to_string(), Style::default().fg(Color::White)),
        ]));
        self.scroll_to_bottom();
    }

    /// Add a warning message to output
    fn push_warning(&mut self, msg: &str) {
        use ratatui::style::{Color, Style};
        use ratatui::text::{Line, Span};

        self.output_lines.lines.push(Line::from(vec![
            Span::styled("  ⚠ ", Style::default().fg(Color::Yellow)),
            Span::styled(msg.to_string(), Style::default().fg(Color::White)),
        ]));
        self.scroll_to_bottom();
    }

    fn scroll_to_bottom(&mut self) {
        self.rows_from_bottom = 0;
    }

    /// Drop the oldest output lines once the buffer exceeds [`MAX_OUTPUT_LINES`].
    ///
    /// Without a cap the output buffer grows without bound over a long session and,
    /// because the whole `Text` is cloned every frame in the renderer, both memory
    /// use and per-frame cost climb indefinitely.
    fn enforce_output_cap(&mut self) {
        let len = self.output_lines.lines.len();
        if len > MAX_OUTPUT_LINES {
            let drop = len - MAX_OUTPUT_LINES;
            self.output_lines.lines.drain(0..drop);
        }
    }
}

/// Entry point for the interactive shell
pub fn execute() -> io::Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(io::Error::other(
            "The shell requires an interactive terminal.",
        ));
    }

    let result = run_tui();
    if result.is_err() {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
    result
}

fn run_tui() -> io::Result<()> {
    // Restore the terminal in the panic hook because release builds use panic = "abort"
    // and skip cleanup during unwinding.
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        previous_hook(info);
    }));

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new();

    let (tx, rx) = mpsc::channel::<AsyncResult>();

    let mut needs_draw = true;
    loop {
        // Bound the output buffer because the renderer clones it for each frame.
        app.enforce_output_cap();
        // Pause rendering during stdout capture to keep terminal frames out of captured output.
        if needs_draw && !capture::capture_in_progress() {
            terminal.draw(|frame| ui::render(frame, &mut app))?;
            needs_draw = false;
        }

        if let Ok(result) = rx.try_recv() {
            app.push_output(result.output);
            app.push_output_raw(""); // blank line
            needs_draw = true;
        }

        // Poll for events with a short timeout for responsive async updates
        if event::poll(std::time::Duration::from_millis(50))? {
            match event::read()? {
                Event::Key(key) => {
                    handle_key_event(key, &mut app, &tx);
                    needs_draw = true;
                }
                Event::Resize(..) => needs_draw = true,
                _ => {}
            }
        }

        if app.should_quit {
            break;
        }
    }

    app.history.save();

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    Ok(())
}

struct AsyncResult {
    output: Text<'static>,
}

fn handle_key_event(key: KeyEvent, app: &mut App, tx: &mpsc::Sender<AsyncResult>) {
    if key.kind == KeyEventKind::Release {
        return;
    }

    if let AppMode::Completing(_) = &app.mode {
        match key.code {
            KeyCode::Tab => {
                if let AppMode::Completing(ref mut state) = app.mode {
                    state.next();
                    let (new_input, new_cursor) = state.apply();
                    app.input = new_input;
                    app.cursor_position = new_cursor;
                }
                return;
            }
            KeyCode::BackTab => {
                if let AppMode::Completing(ref mut state) = app.mode {
                    state.prev();
                    let (new_input, new_cursor) = state.apply();
                    app.input = new_input;
                    app.cursor_position = new_cursor;
                }
                return;
            }
            KeyCode::Esc => {
                if let AppMode::Completing(state) =
                    std::mem::replace(&mut app.mode, AppMode::Normal)
                {
                    (app.input, app.cursor_position) = state.cancel();
                }
                return;
            }
            KeyCode::Enter => {
                // The current completion is already in the input buffer.
                app.mode = AppMode::Normal;
                return;
            }
            _ => {
                // Any other key exits completion mode
                app.mode = AppMode::Normal;
            }
        }
    }

    match (key.modifiers, key.code) {
        (KeyModifiers::CONTROL, KeyCode::Char('c')) => {
            app.should_quit = true;
        }
        (KeyModifiers::CONTROL, KeyCode::Char('a')) => {
            app.cursor_position = 0;
        }
        (KeyModifiers::CONTROL, KeyCode::Char('e')) => {
            app.cursor_position = app.input.len();
        }
        (KeyModifiers::CONTROL, KeyCode::Char('u')) => {
            app.input.clear();
            app.cursor_position = 0;
        }
        (KeyModifiers::CONTROL, KeyCode::Char('w')) if app.cursor_position > 0 => {
            let before = &app.input[..app.cursor_position];
            let trimmed = before.trim_end();
            let word_len = trimmed.split_whitespace().next_back().map_or(0, str::len);
            let new_end = trimmed.len() - word_len;
            app.input.replace_range(new_end..app.cursor_position, "");
            app.cursor_position = new_end;
        }
        (_, KeyCode::Enter) => {
            let line = app.input.trim().to_string();
            if !line.is_empty() {
                if let Some(key) = sensitive_set_key(&line) {
                    app.push_command_echo(&format!("set {key} ****"));
                } else {
                    app.push_command_echo(&line);
                    app.history.add(&line);
                }
                handle_command(&line, app, tx);
            }
            app.input.clear();
            app.cursor_position = 0;
            app.input_scroll = 0;
            app.history.reset_navigation();
            app.history_draft = None;
        }
        (_, KeyCode::Tab) => {
            if let Some(state) = completion::compute_completions(&app.input, app.cursor_position) {
                let (new_input, new_cursor) = state.apply();
                app.input = new_input;
                app.cursor_position = new_cursor;
                if state.candidates.len() > 1 {
                    app.mode = AppMode::Completing(state);
                }
            }
        }
        (_, KeyCode::Up) => {
            if let Some(entry) = app.history.navigate_up() {
                let previous_input = std::mem::replace(&mut app.input, entry.to_owned());
                if app.history_draft.is_none() {
                    app.history_draft = Some((previous_input, app.cursor_position));
                }
                app.cursor_position = app.input.len();
            }
        }
        (_, KeyCode::Down) => match app.history.navigate_down() {
            Some(entry) => {
                app.input = entry.to_string();
                app.cursor_position = app.input.len();
            }
            None => {
                if let Some(draft) = app.history_draft.take() {
                    (app.input, app.cursor_position) = draft;
                }
            }
        },
        // Left arrow — step back one whole character (cursor_position is a byte offset)
        (_, KeyCode::Left) if app.cursor_position > 0 => {
            if let Some(c) = app.input[..app.cursor_position].chars().next_back() {
                app.cursor_position -= c.len_utf8();
            }
        }
        (_, KeyCode::Right) if app.cursor_position < app.input.len() => {
            if let Some(c) = app.input[app.cursor_position..].chars().next() {
                app.cursor_position += c.len_utf8();
            }
        }
        (_, KeyCode::Home) => {
            app.cursor_position = 0;
        }
        (_, KeyCode::End) => {
            app.cursor_position = app.input.len();
        }
        (_, KeyCode::PageUp) => {
            app.rows_from_bottom = app
                .rows_from_bottom
                .saturating_add(app.output_height)
                .min(app.max_scroll);
        }
        (_, KeyCode::PageDown) => {
            app.rows_from_bottom = app.rows_from_bottom.saturating_sub(app.output_height);
        }
        (_, KeyCode::Backspace) if app.cursor_position > 0 => {
            if let Some(c) = app.input[..app.cursor_position].chars().next_back() {
                app.cursor_position -= c.len_utf8();
                app.input.remove(app.cursor_position);
            }
        }
        (_, KeyCode::Delete) if app.cursor_position < app.input.len() => {
            app.input.remove(app.cursor_position);
        }
        (_, KeyCode::Char(c)) => {
            app.input.insert(app.cursor_position, c);
            app.cursor_position += c.len_utf8();
        }
        _ => {}
    }
}

const SET_KEYS: &[&str] = &["token", "secret", "algorithm", "private_key", "wordlist"];

/// Identify assignments whose values should be omitted from the echo and history.
fn sensitive_set_key(line: &str) -> Option<&str> {
    let mut parts = line.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("set") {
        return None;
    }
    parts
        .next()
        .filter(|key| key.eq_ignore_ascii_case("secret") || key.eq_ignore_ascii_case("private_key"))
}

fn split_first_word(input: &str) -> (&str, &str) {
    let input = input.trim_start();
    let (word, rest) = input.split_once(char::is_whitespace).unwrap_or((input, ""));
    (word, rest.trim_start())
}

fn handle_command(line: &str, app: &mut App, tx: &mpsc::Sender<AsyncResult>) {
    let (cmd, args) = split_first_word(line);
    let cmd = cmd.to_lowercase();

    match cmd.as_str() {
        "exit" | "quit" => {
            app.should_quit = true;
        }
        "help" => render_help(app),
        "show" => render_show(app),
        "clear" => {
            app.output_lines = Text::default();
            app.scroll_to_bottom();
        }
        "set" => handle_set(args, app),
        "decode" => handle_decode(args, app),
        "encode" => handle_encode(args, app),
        "verify" => handle_verify(args, app),
        "crack" => handle_crack(args, app, tx),
        "payload" => handle_payload(args, app),
        "scan" => handle_scan(args, app, tx),
        _ => {
            app.push_error(&format!("Unknown command: {cmd}"));
            app.push_output_raw("  Type 'help' for available commands.");
        }
    }

    app.push_output_raw("");
}

fn render_help(app: &mut App) {
    use ratatui::style::{Modifier, Style};
    use ratatui::text::{Line, Span};

    let bold_style = Style::default().add_modifier(Modifier::BOLD);
    let dim_style = Style::default().add_modifier(Modifier::DIM);

    app.output_lines.lines.push(Line::raw(""));
    app.output_lines
        .lines
        .push(Line::from(Span::styled("  Commands", bold_style)));

    let commands = [
        ("set", "<key> <value>", "Set a session variable"),
        ("decode", "[token]", "Decode a JWT token"),
        ("encode", "<json>", "Encode JSON to JWT"),
        ("verify", "[token]", "Verify a JWT token"),
        ("crack", "[token]", "Crack a JWT secret"),
        ("payload", "[token]", "Generate attack payloads"),
        ("scan", "[token]", "Scan for vulnerabilities"),
        ("show", "", "Show current session state"),
        ("clear", "", "Clear the output"),
        ("exit", "", "Exit the shell"),
    ];

    for (name, args, desc) in commands {
        let mut spans = vec![
            Span::raw("    "),
            Span::styled(format!("{name:<10}"), bold_style),
        ];
        if !args.is_empty() {
            spans.push(Span::styled(format!("{args:<16}"), dim_style));
        } else {
            spans.push(Span::raw("                "));
        }
        spans.push(Span::raw(desc));
        app.output_lines.lines.push(Line::from(spans));
    }

    app.output_lines.lines.push(Line::raw(""));
    app.output_lines
        .lines
        .push(Line::from(Span::styled("  Set Keys", bold_style)));
    app.output_lines.lines.push(Line::from(Span::styled(
        "    token, secret, algorithm, private_key, wordlist",
        dim_style,
    )));
    app.output_lines.lines.push(Line::raw(""));
    app.output_lines
        .lines
        .push(Line::from(Span::styled("  Examples", bold_style)));

    let examples = [
        "    set token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc",
        "    set secret my_secret_key",
        "    set algorithm RS256",
        "    decode",
        "    encode {\"sub\":\"1234\"}",
    ];
    for ex in examples {
        app.output_lines
            .lines
            .push(Line::from(Span::styled(ex, dim_style)));
    }

    app.output_lines.lines.push(Line::raw(""));
    app.output_lines
        .lines
        .push(Line::from(Span::styled("  Notes", bold_style)));
    app.output_lines.lines.push(Line::from(Span::styled(
        "    crack/scan run in the background, one at a time. While one is running,",
        dim_style,
    )));
    app.output_lines.lines.push(Line::from(Span::styled(
        "    another command may report it is busy — wait for it to finish and retry.",
        dim_style,
    )));

    app.scroll_to_bottom();
}

fn render_show(app: &mut App) {
    use ratatui::style::{Modifier, Style};
    use ratatui::text::{Line, Span};

    let bold_style = Style::default().add_modifier(Modifier::BOLD);
    let dim_style = Style::default().add_modifier(Modifier::DIM);
    let default_style = Style::default();

    app.output_lines.lines.push(Line::raw(""));
    app.output_lines
        .lines
        .push(Line::from(Span::styled("  Session", bold_style)));

    app.output_lines.lines.push(Line::from(vec![
        Span::styled("    Algorithm:   ", dim_style),
        Span::styled(app.session.algorithm.clone(), default_style),
    ]));

    let token_display = app
        .session
        .token
        .as_deref()
        .map(|t| utils::abbreviate_middle(t, 20, 10))
        .unwrap_or_else(|| "(not set)".to_string());
    let token_style = if app.session.token.is_some() {
        default_style
    } else {
        dim_style
    };
    app.output_lines.lines.push(Line::from(vec![
        Span::styled("    Token:       ", dim_style),
        Span::styled(token_display, token_style),
    ]));

    let (secret_display, s_style) = if app.session.secret.is_some() {
        ("****".to_string(), default_style)
    } else {
        ("(not set)".to_string(), dim_style)
    };
    app.output_lines.lines.push(Line::from(vec![
        Span::styled("    Secret:      ", dim_style),
        Span::styled(secret_display, s_style),
    ]));

    let (pk_display, pk_style) = app
        .session
        .private_key
        .as_ref()
        .map(|p| (p.display().to_string(), default_style))
        .unwrap_or_else(|| ("(not set)".to_string(), dim_style));
    app.output_lines.lines.push(Line::from(vec![
        Span::styled("    Private Key: ", dim_style),
        Span::styled(pk_display, pk_style),
    ]));

    let (wl_display, wl_style) = app
        .session
        .wordlist
        .as_ref()
        .map(|p| (p.display().to_string(), default_style))
        .unwrap_or_else(|| ("(not set)".to_string(), dim_style));
    app.output_lines.lines.push(Line::from(vec![
        Span::styled("    Wordlist:    ", dim_style),
        Span::styled(wl_display, wl_style),
    ]));

    app.scroll_to_bottom();
}

fn handle_set(args: &str, app: &mut App) {
    let (key, value) = split_first_word(args);
    if value.is_empty() {
        app.push_error("Usage: set <key> <value>");
        app.push_output_raw(&format!("  Keys: {}", SET_KEYS.join(", ")));
        return;
    }

    match key {
        "token" => {
            app.session.token = Some(value.to_string());
            let preview = utils::abbreviate_middle(value, 20, 10);
            app.push_success(&format!("Token set: {preview}"));
        }
        "secret" => {
            app.session.secret = Some(value.to_string());
            app.push_success("Secret set: ****");
        }
        "algorithm" => {
            app.session.algorithm = value.to_string();
            app.push_success(&format!("Algorithm set: {value}"));
        }
        "private_key" => {
            let path = PathBuf::from(value);
            if !path.exists() {
                app.push_warning(&format!("Warning: file '{value}' does not exist"));
            }
            app.session.private_key = Some(path);
            app.push_success(&format!("Private key set: {value}"));
        }
        "wordlist" => {
            let path = PathBuf::from(value);
            if !path.exists() {
                app.push_warning(&format!("Warning: file '{value}' does not exist"));
            }
            app.session.wordlist = Some(path);
            app.push_success(&format!("Wordlist set: {value}"));
        }
        _ => {
            app.push_error(&format!("Unknown key: {key}"));
            app.push_output_raw(&format!("  Valid keys: {}", SET_KEYS.join(", ")));
        }
    }
}

/// Resolve the token to use: inline argument or session token
fn resolve_token<'a>(args: &'a str, session: &'a Session) -> Option<&'a str> {
    args.split_whitespace().next().or(session.token.as_deref())
}

fn handle_decode(args: &str, app: &mut App) {
    let token = match resolve_token(args, &app.session) {
        Some(t) => t.to_string(),
        None => {
            app.push_error("No token provided. Use 'set token <jwt>' or 'decode <jwt>'");
            return;
        }
    };
    let output = capture::capture_command_output(|| {
        super::decode::execute(&token);
    });
    app.push_output(output.text);
}

fn handle_encode(json_str: &str, app: &mut App) {
    if json_str.is_empty() {
        app.push_error("Usage: encode <json>");
        return;
    }

    let session = app.session.clone();
    let output = capture::capture_command_output(|| {
        super::encode::execute(
            json_str,
            session.secret.as_deref(),
            session.private_key.as_ref(),
            &session.algorithm,
            session.algorithm.to_lowercase() == "none",
            &[],
            false,
            false,
        );
    });
    app.push_output(output.text);
}

fn handle_verify(args: &str, app: &mut App) {
    let token = match resolve_token(args, &app.session) {
        Some(t) => t.to_string(),
        None => {
            app.push_error("No token provided. Use 'set token <jwt>' or 'verify <jwt>'");
            return;
        }
    };
    let session = app.session.clone();
    let output = capture::capture_command_output(|| {
        super::verify::execute(
            &token,
            session.secret.as_deref(),
            session.private_key.as_ref(),
            false,
        );
    });
    app.push_output(output.text);
}

fn handle_crack(args: &str, app: &mut App, tx: &mpsc::Sender<AsyncResult>) {
    let token = match resolve_token(args, &app.session) {
        Some(t) => t.to_string(),
        None => {
            app.push_error("No token provided. Use 'set token <jwt>' or 'crack <jwt>'");
            return;
        }
    };

    app.push_output_raw("  Cracking in background...");

    let session = app.session.clone();
    let tx = tx.clone();
    std::thread::spawn(move || {
        let output = capture::capture_command_output(|| {
            super::crack::execute(
                &token,
                "dict",
                &session.wordlist,
                "abcdefghijklmnopqrstuvwxyz0123456789",
                &None,
                20,
                1, // min
                4, // max
                false,
                false,
                &None,
                &None,
            );
        });
        let _ = tx.send(AsyncResult {
            output: output.text,
        });
    });
}

fn handle_payload(args: &str, app: &mut App) {
    let token = match resolve_token(args, &app.session) {
        Some(t) => t.to_string(),
        None => {
            app.push_error("No token provided. Use 'set token <jwt>' or 'payload <jwt>'");
            return;
        }
    };
    let output = capture::capture_command_output(|| {
        super::payload::execute(&token, None, None, "https", None, None);
    });
    app.push_output(output.text);
}

fn handle_scan(args: &str, app: &mut App, tx: &mpsc::Sender<AsyncResult>) {
    let token = match resolve_token(args, &app.session) {
        Some(t) => t.to_string(),
        None => {
            app.push_error("No token provided. Use 'set token <jwt>' or 'scan <jwt>'");
            return;
        }
    };

    app.push_output_raw("  Scanning in background...");

    let session = app.session.clone();
    let tx = tx.clone();
    std::thread::spawn(move || {
        let output = capture::capture_command_output(|| {
            super::scan::execute(&token, None, false, false, session.wordlist.as_ref(), 100);
        });
        let _ = tx.send(AsyncResult {
            output: output.text,
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_replaces_only_the_current_word() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        app.input = "deco\u{3000}토큰".into();
        app.cursor_position = 2;

        handle_key_event(
            KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE),
            &mut app,
            &tx,
        );

        assert_eq!(app.input, "decode\u{3000}토큰");
        assert_eq!(app.cursor_position, "decode\u{3000}".len());
    }

    #[test]
    fn cycling_completions_keeps_the_original_arguments() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        app.input = "s  value".into();
        app.cursor_position = 1;

        let tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        handle_key_event(tab, &mut app, &tx);
        assert_eq!(app.input, "set  value");
        handle_key_event(tab, &mut app, &tx);
        assert_eq!(app.input, "scan  value");
        handle_key_event(
            KeyEvent::new(KeyCode::BackTab, KeyModifiers::SHIFT),
            &mut app,
            &tx,
        );
        handle_key_event(
            KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE),
            &mut app,
            &tx,
        );
        assert_eq!(app.input, "set  value");
        assert!(matches!(app.mode, AppMode::Normal));
    }

    #[test]
    fn escape_restores_input_and_cursor_after_cycling_completions() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        let original = "sh  한글";
        app.input = original.to_owned();
        app.cursor_position = 1;

        let tab = KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE);
        handle_key_event(tab, &mut app, &tx);
        handle_key_event(tab, &mut app, &tx);
        assert_ne!(app.input, original);

        let escape = KeyEvent::new(KeyCode::Esc, KeyModifiers::NONE);
        handle_key_event(escape, &mut app, &tx);

        assert_eq!(app.input, original);
        assert_eq!(app.cursor_position, 1);
        assert!(matches!(app.mode, AppMode::Normal));
    }

    #[test]
    fn enter_preserves_spaces_in_set_values_and_masks_the_secret() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);
        app.input = "set\u{3000}secret   spaced  value".into();
        app.cursor_position = app.input.len();
        handle_key_event(enter, &mut app, &tx);

        assert_eq!(app.session.secret.as_deref(), Some("spaced  value"));
        let output = app.output_lines.to_string();
        assert!(output.contains("set secret ****"), "{output}");
        assert!(!output.contains("spaced  value"), "{output}");

        app.input = "set   private_key /tmp/key with spaces.pem".into();
        app.cursor_position = app.input.len();
        handle_key_event(enter, &mut app, &tx);
        assert_eq!(
            app.session.private_key,
            Some(PathBuf::from("/tmp/key with spaces.pem"))
        );
    }

    #[test]
    fn ctrl_w_understands_unicode_whitespace() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        let prefix = "set\u{3000}";
        app.input = format!("{prefix}비밀 trailing");
        app.cursor_position = format!("{prefix}비밀").len();

        handle_key_event(
            KeyEvent::new(KeyCode::Char('w'), KeyModifiers::CONTROL),
            &mut app,
            &tx,
        );

        assert_eq!(app.input, format!("{prefix} trailing"));
        assert_eq!(app.cursor_position, prefix.len());
    }

    #[test]
    fn key_release_does_not_repeat_an_edit() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        let key = KeyCode::Char('a');
        let modifiers = KeyModifiers::NONE;
        handle_key_event(KeyEvent::new(key, modifiers), &mut app, &tx);
        handle_key_event(
            KeyEvent::new_with_kind(key, modifiers, crossterm::event::KeyEventKind::Release),
            &mut app,
            &tx,
        );
        assert_eq!(app.input, "a");
    }

    #[test]
    fn test_sensitive_set_key() {
        assert_eq!(sensitive_set_key("set secret hunter2"), Some("secret"));
        assert_eq!(
            sensitive_set_key("  SET   Secret   hunter2  "),
            Some("Secret")
        );
        assert_eq!(
            sensitive_set_key("set private_key /path/to/key.pem"),
            Some("private_key")
        );
        for line in [
            "set token eyJ...",
            "set algorithm HS256",
            "decode eyJ...",
            "set",
            "",
        ] {
            assert_eq!(sensitive_set_key(line), None);
        }
    }

    #[test]
    fn test_enforce_output_cap_bounds_buffer() {
        let mut app = App::new();
        for i in 0..(MAX_OUTPUT_LINES + 500) {
            app.output_lines
                .lines
                .push(ratatui::text::Line::raw(format!("line {i}")));
        }
        app.enforce_output_cap();
        assert_eq!(app.output_lines.lines.len(), MAX_OUTPUT_LINES);
        let last = app.output_lines.lines.last().unwrap();
        let text: String = last.spans.iter().map(|s| s.content.as_ref()).collect();
        assert_eq!(text, format!("line {}", MAX_OUTPUT_LINES + 500 - 1));
    }

    #[test]
    fn history_down_keeps_input_when_not_browsing() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        app.input = "help".to_owned();
        app.cursor_position = 2;

        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        handle_key_event(down, &mut app, &tx);

        assert_eq!(app.input, "help");
        assert_eq!(app.cursor_position, 2);
    }

    #[test]
    fn submitting_a_blank_line_clears_input_and_finishes_history_navigation() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        app.history.add("show");
        app.input = "help".to_owned();
        app.cursor_position = 4;

        for (code, modifiers) in [
            (KeyCode::Up, KeyModifiers::NONE),
            (KeyCode::Char('u'), KeyModifiers::CONTROL),
            (KeyCode::Char(' '), KeyModifiers::NONE),
        ] {
            handle_key_event(KeyEvent::new(code, modifiers), &mut app, &tx);
        }
        for code in [KeyCode::Enter, KeyCode::Down] {
            handle_key_event(KeyEvent::new(code, KeyModifiers::NONE), &mut app, &tx);
        }

        assert!(app.input.is_empty());
        assert_eq!(app.cursor_position, 0);
        assert!(app.history_draft.is_none());
    }

    #[test]
    fn history_roundtrip_restores_the_draft_and_cursor() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        app.history.add("help");
        app.history.add("show");
        app.input = "한글 draft".to_owned();
        app.cursor_position = "한".len();

        let up = KeyEvent::new(KeyCode::Up, KeyModifiers::NONE);
        let down = KeyEvent::new(KeyCode::Down, KeyModifiers::NONE);
        handle_key_event(up, &mut app, &tx);
        assert_eq!(app.input, "show");
        handle_key_event(up, &mut app, &tx);
        assert_eq!(app.input, "help");
        handle_key_event(down, &mut app, &tx);
        assert_eq!(app.input, "show");
        handle_key_event(down, &mut app, &tx);

        assert_eq!(app.input, "한글 draft");
        assert_eq!(app.cursor_position, "한".len());
    }

    #[test]
    fn test_session_default() {
        let session = Session::default();
        assert_eq!(session.algorithm, "HS256");
        assert!(session.token.is_none());
        assert!(session.secret.is_none());
        assert!(session.private_key.is_none());
        assert!(session.wordlist.is_none());
    }

    #[test]
    fn test_session_prompt_no_token() {
        let session = Session::default();
        assert_eq!(session.prompt(), "jwt-hack(HS256)[---]> ");
    }

    #[test]
    fn test_session_prompt_with_token() {
        let session = Session {
            token: Some("eyJ...".to_string()),
            ..Default::default()
        };
        assert_eq!(session.prompt(), "jwt-hack(HS256)[JWT]> ");
    }

    #[test]
    fn test_session_prompt_custom_algorithm() {
        let session = Session {
            algorithm: "RS256".to_string(),
            ..Default::default()
        };
        assert_eq!(session.prompt(), "jwt-hack(RS256)[---]> ");
    }

    #[test]
    fn test_handle_set_token() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command(
            "set token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc",
            &mut app,
            &tx,
        );
        assert_eq!(
            app.session.token.as_deref(),
            Some("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abc")
        );
    }

    #[test]
    fn test_handle_set_secret() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set secret my_secret", &mut app, &tx);
        assert_eq!(app.session.secret.as_deref(), Some("my_secret"));
    }

    #[test]
    fn test_handle_set_algorithm() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set algorithm RS256", &mut app, &tx);
        assert_eq!(app.session.algorithm, "RS256");
    }

    #[test]
    fn test_handle_set_private_key() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set private_key /tmp/key.pem", &mut app, &tx);
        assert_eq!(app.session.private_key, Some(PathBuf::from("/tmp/key.pem")));
    }

    #[test]
    fn test_handle_set_wordlist() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set wordlist /tmp/words.txt", &mut app, &tx);
        assert_eq!(app.session.wordlist, Some(PathBuf::from("/tmp/words.txt")));
    }

    #[test]
    fn test_handle_set_unknown_key() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set unknown value", &mut app, &tx);
    }

    #[test]
    fn test_handle_set_missing_value() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set token", &mut app, &tx);
    }

    #[test]
    fn test_handle_command_exit() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("exit", &mut app, &tx);
        assert!(app.should_quit);
    }

    #[test]
    fn test_handle_command_quit() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("quit", &mut app, &tx);
        assert!(app.should_quit);
    }

    #[test]
    fn test_handle_command_unknown() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("unknown_cmd", &mut app, &tx);
        assert!(!app.should_quit);
    }

    #[test]
    fn test_handle_command_help() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("help", &mut app, &tx);
        assert!(!app.should_quit);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_command_show() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("show", &mut app, &tx);
        assert!(!app.should_quit);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_command_clear() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        app.push_output_raw("some output");
        assert!(!app.output_lines.lines.is_empty());
        handle_command("clear", &mut app, &tx);
        // clear resets to empty Text; "".lines() yields nothing so output stays empty
        assert!(app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_decode_with_inline_token() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("decode invalid.token.here", &mut app, &tx);
        assert!(!app.should_quit);
    }

    #[test]
    fn test_handle_decode_no_token() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("decode", &mut app, &tx);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_resolve_token_inline() {
        let session = Session::default();
        assert_eq!(
            resolve_token("inline_token", &session),
            Some("inline_token")
        );
    }

    #[test]
    fn test_resolve_token_from_session() {
        let session = Session {
            token: Some("session_token".to_string()),
            ..Default::default()
        };
        assert_eq!(resolve_token("", &session), Some("session_token"));
    }

    #[test]
    fn test_resolve_token_none() {
        let session = Session::default();
        assert_eq!(resolve_token("", &session), None);
    }

    #[test]
    fn test_app_push_output() {
        let mut app = App::new();
        app.push_output_raw("hello");
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_app_push_command_echo() {
        let mut app = App::new();
        app.push_command_echo("decode");
        assert_eq!(app.output_lines.lines.len(), 1);
    }

    #[test]
    fn test_app_push_success_error_warning() {
        let mut app = App::new();
        app.push_success("ok");
        app.push_error("fail");
        app.push_warning("warn");
        assert_eq!(app.output_lines.lines.len(), 3);
    }

    #[test]
    fn test_handle_command_encode_runs() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set secret shellsecret", &mut app, &tx);
        let before = app.output_lines.lines.len();
        handle_command("encode {\"sub\":\"1\"}", &mut app, &tx);
        assert!(!app.should_quit);
        assert_eq!(app.session.secret.as_deref(), Some("shellsecret"));
        assert!(app.output_lines.lines.len() > before);
    }

    #[test]
    fn test_handle_command_encode_missing_json_errors() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("encode", &mut app, &tx);
        assert!(!app.should_quit);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_command_verify_runs() {
        // Build a real token so the verify path exercises signature checking.
        let token = crate::jwt::encode(&serde_json::json!({"sub": "1"}), "shellsecret", "HS256")
            .expect("encode token");
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command(&format!("set token {token}"), &mut app, &tx);
        handle_command("set secret shellsecret", &mut app, &tx);
        let before = app.output_lines.lines.len();
        handle_command("verify", &mut app, &tx);
        assert!(!app.should_quit);
        assert!(app.output_lines.lines.len() > before);
    }

    #[test]
    fn test_handle_command_verify_no_token_errors() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("verify", &mut app, &tx);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_command_payload_runs() {
        let token = crate::jwt::encode(&serde_json::json!({"sub": "1"}), "s", "HS256")
            .expect("encode token");
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command(&format!("payload {token}"), &mut app, &tx);
        assert!(!app.should_quit);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_command_crack_no_token_errors() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("crack", &mut app, &tx);
        assert!(!app.should_quit);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_command_crack_with_token_starts_background() {
        let token = crate::jwt::encode(&serde_json::json!({"sub": "1"}), "s", "HS256")
            .expect("encode token");
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command(&format!("crack {token}"), &mut app, &tx);
        assert!(!app.should_quit);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_handle_command_scan_with_token_starts_background() {
        let token = crate::jwt::encode(&serde_json::json!({"sub": "1"}), "s", "HS256")
            .expect("encode token");
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command(&format!("scan {token}"), &mut app, &tx);
        assert!(!app.should_quit);
        assert!(!app.output_lines.lines.is_empty());
    }

    #[test]
    fn test_full_workflow_set_and_show() {
        let mut app = App::new();
        let (tx, _rx) = mpsc::channel();
        handle_command("set algorithm RS256", &mut app, &tx);
        handle_command("set token a.b.c", &mut app, &tx);
        handle_command("set secret sekret", &mut app, &tx);
        handle_command("show", &mut app, &tx);

        assert_eq!(app.session.algorithm, "RS256");
        assert_eq!(app.session.token.as_deref(), Some("a.b.c"));
        assert_eq!(app.session.secret.as_deref(), Some("sekret"));
        assert_eq!(app.session.prompt(), "jwt-hack(RS256)[JWT]> ");
    }
}
