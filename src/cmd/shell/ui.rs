use ratatui::{
    layout::{Constraint, Layout, Position, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap},
    Frame,
};

use super::{App, AppMode};

/// Main render function — draws all UI components
pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();

    let chunks = Layout::vertical([
        Constraint::Length(1), // title bar
        Constraint::Min(3),    // output area
        Constraint::Length(3), // input area
        Constraint::Length(1), // status bar
    ])
    .split(area);

    render_title_bar(frame, app, chunks[0]);
    render_output_area(frame, app, chunks[1]);
    render_input_area(frame, app, chunks[2]);
    render_status_bar(frame, app, chunks[3]);

    // Completion popup overlays the output area (drawn last)
    if let AppMode::Completing(ref state) = app.mode {
        render_completion_popup(frame, state, chunks[1]);
    }
}

/// Columns of horizontal rule that fill the title bar between the fixed left
/// label and the right-aligned session indicators.
///
fn title_rule_width(area_width: u16, left: &str, right: &str) -> u16 {
    let used = Span::raw(left).width() + Span::raw(right).width();
    usize::from(area_width).saturating_sub(used) as u16
}

fn render_title_bar(frame: &mut Frame, app: &App, area: Rect) {
    let left = Span::styled(
        " jwt-hack shell ",
        Style::default()
            .fg(Color::Cyan)
            .add_modifier(Modifier::BOLD),
    );

    let alg = Span::styled(
        format!(" {} ", app.session.algorithm),
        Style::default().fg(Color::Green),
    );
    let sep1 = Span::styled(" │ ", Style::default().fg(Color::DarkGray));

    let token_indicator = if app.session.token.is_some() {
        Span::styled("JWT", Style::default().fg(Color::Yellow))
    } else {
        Span::styled("---", Style::default().fg(Color::DarkGray))
    };

    let sep2 = Span::styled(" │ ", Style::default().fg(Color::DarkGray));
    let secret_indicator = if app.session.secret.is_some() {
        Span::styled("●secret", Style::default().fg(Color::Green))
    } else {
        Span::styled("○secret", Style::default().fg(Color::DarkGray))
    };

    let right_text = format!(
        " {} │ {} │ {} ",
        app.session.algorithm,
        if app.session.token.is_some() {
            "JWT"
        } else {
            "---"
        },
        if app.session.secret.is_some() {
            "●secret"
        } else {
            "○secret"
        },
    );

    let left_text = " jwt-hack shell ";
    // Measure visible columns because the status glyphs occupy multiple UTF-8 bytes.
    let padding_len = title_rule_width(area.width, left_text, &right_text);

    let title_line = Line::from(vec![
        left,
        Span::styled(" ", Style::default().fg(Color::DarkGray)),
        Span::styled(
            "─".repeat(padding_len.saturating_sub(2) as usize),
            Style::default().fg(Color::DarkGray),
        ),
        Span::styled(" ", Style::default().fg(Color::DarkGray)),
        alg,
        sep1,
        token_indicator,
        sep2,
        secret_indicator,
        Span::raw(" "),
    ]);

    frame.render_widget(
        Paragraph::new(title_line).style(Style::default().bg(Color::Reset)),
        area,
    );
}

fn render_output_area(frame: &mut Frame, app: &mut App, area: Rect) {
    let output_text = if app.output_lines.lines.is_empty() {
        Text::styled(
            "  Type 'help' for available commands.",
            Style::default().fg(Color::DarkGray),
        )
    } else {
        app.output_lines.clone()
    };

    let output = Paragraph::new(output_text).wrap(Wrap { trim: false });
    app.output_height = area.height;
    let rows = output.line_count(area.width);
    app.max_scroll =
        u16::try_from(rows.saturating_sub(usize::from(area.height))).unwrap_or(u16::MAX);
    app.rows_from_bottom = app.rows_from_bottom.min(app.max_scroll);
    let scroll = app.max_scroll - app.rows_from_bottom;
    frame.render_widget(output.scroll((scroll, 0)), area);
}

fn render_input_area(frame: &mut Frame, app: &mut App, area: Rect) {
    let prompt = app.session.prompt();

    let input_line = Line::from(vec![
        Span::styled(
            &prompt,
            Style::default()
                .fg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        ),
        Span::raw(&app.input),
    ]);

    let input_block = Block::default()
        .borders(Borders::ALL)
        .border_style(Style::default().fg(Color::DarkGray));

    let inner = input_block.inner(area);
    frame.render_widget(input_block, area);
    if inner.is_empty() {
        return;
    }

    let mut cursor_column =
        Span::raw(prompt.as_str()).width() + Span::raw(&app.input[..app.cursor_position]).width();
    let visible_width = usize::from(inner.width);
    let min_skip = cursor_column.saturating_sub(visible_width - 1);
    let skip = if min_skip == 0 {
        0
    } else {
        app.input_scroll.clamp(min_skip, cursor_column)
    };
    let input_line = if skip > 0 {
        let mut skipped = 0;
        let spans = input_line
            .styled_graphemes(Style::default())
            .skip_while(|grapheme| {
                if skipped >= skip {
                    return false;
                }
                skipped += Span::raw(grapheme.symbol).width();
                true
            })
            .take(visible_width)
            .map(|grapheme| Span::styled(grapheme.symbol, grapheme.style))
            .collect::<Vec<_>>();
        cursor_column = cursor_column.saturating_sub(skipped);
        app.input_scroll = skipped;
        Line::from(spans)
    } else {
        app.input_scroll = 0;
        input_line
    };

    frame.render_widget(Paragraph::new(input_line), inner);
    frame.set_cursor_position(Position::new(inner.x + cursor_column as u16, inner.y));
}

fn render_status_bar(frame: &mut Frame, _app: &App, area: Rect) {
    let hints = Line::from(vec![
        Span::styled(" Tab", Style::default().fg(Color::Yellow)),
        Span::styled(" complete  │  ", Style::default().fg(Color::DarkGray)),
        Span::styled("↑↓", Style::default().fg(Color::Yellow)),
        Span::styled(" history  │  ", Style::default().fg(Color::DarkGray)),
        Span::styled("PgUp/PgDn", Style::default().fg(Color::Yellow)),
        Span::styled(" scroll  │  ", Style::default().fg(Color::DarkGray)),
        Span::styled("Ctrl+C", Style::default().fg(Color::Yellow)),
        Span::styled(" exit", Style::default().fg(Color::DarkGray)),
    ]);

    frame.render_widget(Paragraph::new(hints), area);
}

fn render_completion_popup(
    frame: &mut Frame,
    state: &super::completion::CompletionState,
    output_area: Rect,
) {
    let max_visible = 8.min(state.candidates.len());
    let popup_height = (max_visible as u16 + 2).min(output_area.height);
    let popup_width = state.candidates.iter().map(|c| c.len()).max().unwrap_or(10) as u16 + 4;
    let popup_width = popup_width.min(output_area.width.saturating_sub(1));
    if popup_height < 3 || popup_width < 3 {
        return;
    }

    let popup_area = Rect::new(
        output_area.x + 1,
        output_area.bottom() - popup_height,
        popup_width,
        popup_height,
    );

    frame.render_widget(Clear, popup_area);

    let items = state
        .candidates
        .iter()
        .map(|candidate| ListItem::new(candidate.as_str()));
    let popup = List::new(items)
        .style(Style::default().fg(Color::White))
        .highlight_style(
            Style::default()
                .fg(Color::Black)
                .bg(Color::Cyan)
                .add_modifier(Modifier::BOLD),
        )
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Cyan))
                .title(" Completions "),
        );

    let mut list_state = ListState::default().with_selected(Some(state.selected_index));
    frame.render_stateful_widget(popup, popup_area, &mut list_state);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cmd::shell::{completion, handle_key_event};
    use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
    use ratatui::backend::TestBackend;
    use ratatui::Terminal;
    use std::sync::mpsc;

    fn test_app() -> App {
        App::new()
    }

    #[test]
    fn test_title_rule_width_counts_visible_columns_not_bytes() {
        // The status glyphs occupy one terminal column each.
        let left = " jwt-hack shell "; // 16 columns, all ASCII
        let right = " HS256 │ JWT │ ●secret "; // 23 columns, 29 bytes
        let width = 80u16;

        let cols = title_rule_width(width, left, right);
        assert_eq!(cols, 41);

        assert_eq!(
            cols as usize + left.chars().count() + right.chars().count(),
            width as usize
        );

        let byte_based = width.saturating_sub(left.len() as u16 + right.len() as u16);
        assert_ne!(cols, byte_based);
    }

    #[test]
    fn test_title_rule_width_saturates_on_narrow_terminal() {
        assert_eq!(
            title_rule_width(4, " jwt-hack shell ", " HS256 │ JWT │ ●secret "),
            0
        );
    }

    #[test]
    fn title_rule_accounts_for_wide_characters() {
        assert_eq!(title_rule_width(6, "a", "한"), 3);
    }

    #[test]
    fn test_render_does_not_panic() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = test_app();
        terminal
            .draw(|frame| {
                render(frame, &mut app);
            })
            .unwrap();
    }

    #[test]
    fn test_render_with_output() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = test_app();
        app.output_lines = Text::raw("  > decode\n  Token decoded successfully\n");
        terminal
            .draw(|frame| {
                render(frame, &mut app);
            })
            .unwrap();
    }

    #[test]
    fn page_navigation_uses_wrapped_rows_and_stops_at_each_end() {
        let mut terminal = Terminal::new(TestBackend::new(10, 8)).unwrap();
        let mut app = test_app();
        app.output_lines = Text::raw(format!(
            "0\n{}{}{}{}{}\n6",
            "1".repeat(10),
            "2".repeat(10),
            "3".repeat(10),
            "4".repeat(10),
            "5".repeat(10)
        ));
        let (tx, _rx) = mpsc::channel();

        for (key, expected) in [
            (None, ["4", "5", "6"]),
            (Some(KeyCode::PageUp), ["1", "2", "3"]),
            (Some(KeyCode::PageUp), ["0", "1", "2"]),
            (Some(KeyCode::PageUp), ["0", "1", "2"]),
            (Some(KeyCode::PageDown), ["3", "4", "5"]),
            (Some(KeyCode::PageDown), ["4", "5", "6"]),
            (Some(KeyCode::PageDown), ["4", "5", "6"]),
            (Some(KeyCode::PageUp), ["1", "2", "3"]),
        ] {
            if let Some(key) = key {
                handle_key_event(KeyEvent::new(key, KeyModifiers::NONE), &mut app, &tx);
            }
            terminal.draw(|frame| render(frame, &mut app)).unwrap();
            let buffer = terminal.backend().buffer();
            assert_eq!(
                std::array::from_fn::<_, 3, _>(|y| buffer[(0, y as u16 + 1)].symbol()),
                expected,
                "{key:?}"
            );
        }

        terminal.backend_mut().resize(10, 12);
        terminal.draw(|frame| render(frame, &mut app)).unwrap();
        assert_eq!(app.output_height, 7);
        assert_eq!(app.rows_from_bottom, 0);
        assert_eq!(terminal.backend().buffer()[(0, 7)].symbol(), "6");
    }

    #[test]
    fn completion_popup_keeps_the_selected_item_visible_within_the_output_pane() {
        for height in [8, 24] {
            let mut terminal = Terminal::new(TestBackend::new(36, height)).unwrap();
            let mut app = test_app();
            app.input = "set algorithm ".to_owned();
            let mut state = completion::compute_completions(&app.input, app.input.len()).unwrap();
            state.prev();
            (app.input, app.cursor_position) = state.apply();
            app.mode = AppMode::Completing(state);

            terminal.draw(|frame| render(frame, &mut app)).unwrap();

            let buffer = terminal.backend().buffer();
            assert!(buffer
                .content
                .iter()
                .any(|cell| cell.bg == Color::Cyan && cell.symbol() == "n"));
            assert_eq!(buffer[(1, 0)].symbol(), "j");
            assert_eq!(buffer[(0, height - 4)].symbol(), "┌");
        }
    }

    #[test]
    fn tiny_terminal_does_not_draw_a_cursor_outside_the_input() {
        let mut terminal = Terminal::new(TestBackend::new(2, 2)).unwrap();
        let mut app = test_app();
        app.mode = AppMode::Completing(completion::compute_completions("", 0).unwrap());
        terminal.draw(|frame| render(frame, &mut app)).unwrap();
    }

    #[test]
    fn test_cursor_uses_visible_columns_before_the_insertion_point() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = test_app();
        let prefix = "한e\u{301}";
        app.input = format!("{prefix}尾");
        app.cursor_position = prefix.len();

        terminal.draw(|frame| render(frame, &mut app)).unwrap();

        // One border column, 22 prompt columns and three input columns.
        assert_eq!(
            terminal.get_cursor_position().unwrap(),
            Position::new(26, 21)
        );
    }

    #[test]
    fn long_unicode_input_shows_the_caret_and_text_on_both_ends() {
        let mut terminal = Terminal::new(TestBackend::new(20, 8)).unwrap();
        let mut app = test_app();
        app.input = format!("start{}한e\u{301}尾", "x".repeat(40));
        app.cursor_position = app.input.len();
        let (tx, _rx) = mpsc::channel();

        terminal.draw(|frame| render(frame, &mut app)).unwrap();
        let cursor = terminal.get_cursor_position().unwrap();
        assert_eq!(cursor, Position::new(18, 5));
        assert_eq!(terminal.backend().buffer()[(16, 5)].symbol(), "尾");
        assert_eq!(terminal.backend().buffer()[(15, 5)].symbol(), "e\u{301}");

        handle_key_event(
            KeyEvent::new(KeyCode::Home, KeyModifiers::NONE),
            &mut app,
            &tx,
        );
        terminal.draw(|frame| render(frame, &mut app)).unwrap();
        let cursor = terminal.get_cursor_position().unwrap();
        assert_eq!(terminal.backend().buffer()[cursor].symbol(), "s");
    }

    #[test]
    fn test_render_with_input() {
        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = test_app();
        app.input = "set token eyJ".to_string();
        app.cursor_position = 13;
        terminal
            .draw(|frame| {
                render(frame, &mut app);
            })
            .unwrap();
    }
}
