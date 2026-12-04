use ratatui::Frame;
use ratatui::layout::{Constraint, Layout, Position};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph};
use unicode_width::UnicodeWidthChar;

use crate::app::{App, Entry};

const MAX_INPUT_ROWS: usize = 6;
const MAX_TOOL_OUTPUT_LINES: usize = 100;
const ARGS_PREVIEW_CHARS: usize = 60;

pub fn render(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let input_width = usize::from(area.width.saturating_sub(2)).max(1);
    let (rows, (cursor_row, cursor_col)) = layout_input(&app.input, app.cursor, input_width);
    let visible = rows.len().min(MAX_INPUT_ROWS);

    let inner_width = usize::from(area.width.saturating_sub(2)).max(8);
    // A modal (approval or question) takes over the input box.
    let modal: Option<(&str, Color, Vec<Line<'static>>)> = if let Some(ask) = &app.ask {
        Some((" question ", Color::Cyan, ask_lines(ask, inner_width)))
    } else {
        app.approval.as_ref().map(|r| {
            (
                " approval needed ",
                Color::Yellow,
                approval_lines(r, inner_width),
            )
        })
    };
    let bottom_height = match &modal {
        Some((_, _, lines)) => lines.len() as u16 + 2,
        None => visible as u16 + 2,
    };
    let plan_rows = plan_lines(app, inner_width);
    let plan_height = if plan_rows.is_empty() {
        0
    } else {
        plan_rows.len() as u16 + 2
    };

    let [feed_area, plan_area, input_area, status_area] = Layout::vertical([
        Constraint::Min(1),
        Constraint::Length(plan_height),
        Constraint::Length(bottom_height),
        Constraint::Length(1),
    ])
    .areas(area);

    if plan_height > 0 {
        let done = app.plan.iter().filter(|t| t.status.is_finished()).count();
        frame.render_widget(
            Paragraph::new(plan_rows).block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_style(Style::new().dim())
                    .title(format!(" plan {done}/{} · Ctrl+T hide ", app.plan.len())),
            ),
            plan_area,
        );
    }

    let lines = feed_lines(app, usize::from(feed_area.width));
    let height = usize::from(feed_area.height);
    app.scroll_back = app.scroll_back.min(lines.len().saturating_sub(height));
    let end = lines.len() - app.scroll_back;
    let start = end.saturating_sub(height);
    frame.render_widget(Paragraph::new(lines[start..end].to_vec()), feed_area);

    if let Some((title, color, lines)) = modal {
        frame.render_widget(
            Paragraph::new(lines).block(
                Block::new()
                    .borders(Borders::ALL)
                    .border_style(Style::new().fg(color))
                    .title(title),
            ),
            input_area,
        );
        frame.render_widget(Paragraph::new(status_line(app)), status_area);
        return;
    }

    let first_row = (cursor_row + 1).saturating_sub(visible);
    let title = if app.running {
        " running… Esc to interrupt "
    } else {
        " Enter send · Alt+Enter newline · Ctrl+O tool output "
    };
    let input_lines: Vec<Line> = rows[first_row..first_row + visible]
        .iter()
        .map(|r| Line::raw(r.as_str()))
        .collect();
    frame.render_widget(
        Paragraph::new(input_lines).block(Block::new().borders(Borders::ALL).title(title)),
        input_area,
    );
    frame.set_cursor_position(Position {
        x: input_area.x + 1 + cursor_col as u16,
        y: input_area.y + 1 + (cursor_row - first_row) as u16,
    });

    frame.render_widget(Paragraph::new(status_line(app)), status_area);
}

const MAX_PLAN_ROWS: usize = 8;

/// The plan, windowed around the current task when it does not fit.
fn plan_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    use kotaro_memory::Status;
    if !app.show_plan || app.plan.is_empty() {
        return Vec::new();
    }
    let current = app
        .plan
        .iter()
        .position(|t| t.status == Status::InProgress)
        .or_else(|| app.plan.iter().position(|t| t.status == Status::Pending))
        .unwrap_or(app.plan.len() - 1);
    let start = (current + 1)
        .saturating_sub(MAX_PLAN_ROWS / 2)
        .min(app.plan.len().saturating_sub(MAX_PLAN_ROWS));
    app.plan
        .iter()
        .skip(start)
        .take(MAX_PLAN_ROWS)
        .map(|t| {
            let (mark, style) = match t.status {
                Status::Pending => ("○", Style::new().dim()),
                Status::InProgress => ("▶", Style::new().yellow().bold()),
                Status::Done => ("✓", Style::new().green()),
                Status::Blocked => ("!", Style::new().red()),
                Status::Skipped => ("–", Style::new().dim()),
            };
            let indent = if t.id.contains('.') { "  " } else { "" };
            Line::styled(
                truncate(&format!("{indent}{mark} {} {}", t.id, t.title), width),
                style,
            )
        })
        .collect()
}

fn ask_lines(ask: &crate::ask::AskState, width: usize) -> Vec<Line<'static>> {
    use kotaro_tools::ask::QuestionKind;
    let q = ask.current();
    let mut lines = vec![Line::from(vec![
        Span::styled(
            format!("({}/{}) ", ask.index + 1, ask.questions.len()),
            Style::new().dim(),
        ),
        Span::styled(q.prompt.clone(), Style::new().bold()),
    ])];
    for (i, label) in ask.rows().iter().enumerate() {
        let selected = i == ask.cursor && ask.typing.is_none();
        let marker = if selected { "▸" } else { " " };
        let check = match q.kind {
            QuestionKind::Multi if i < q.options.len() => {
                if ask.checked.get(i).copied().unwrap_or(false) {
                    "[x] "
                } else {
                    "[ ] "
                }
            }
            _ => "",
        };
        let mut text = format!("{marker} {}. {check}{label}", i + 1);
        if let Some(o) = q.options.get(i) {
            if o.recommended {
                text.push_str("  (recommended)");
            }
            if let Some(d) = &o.description {
                text.push_str(&format!(" — {d}"));
            }
        }
        let style = if selected {
            Style::new().cyan().bold()
        } else {
            Style::new()
        };
        lines.push(Line::styled(truncate(&text, width), style));
    }
    if let Some(buf) = &ask.typing {
        lines.push(Line::from(vec![
            Span::styled("> ", Style::new().cyan().bold()),
            Span::raw(format!("{buf}▍")),
        ]));
    }
    let hint = match (&ask.typing, q.kind) {
        (Some(_), _) => "Enter confirm · Esc back",
        (None, QuestionKind::Multi) => "↑↓ move · Space toggle · Enter confirm · Esc dismiss",
        (None, QuestionKind::YesNo) => "y/n · ↑↓ + Enter · Esc dismiss",
        _ => "↑↓ or 1-9 · Enter select · Esc dismiss",
    };
    lines.push(Line::styled(hint, Style::new().dim()));
    lines
}

const MAX_APPROVAL_SUMMARY_ROWS: usize = 6;

fn approval_lines(request: &kotaro_core::ApprovalRequest, width: usize) -> Vec<Line<'static>> {
    let class_color = match request.class {
        kotaro_security::Class::Destructive => Color::Red,
        _ => Color::Yellow,
    };
    let mut lines = vec![Line::from(vec![
        Span::styled(
            format!("[{}] ", request.class),
            Style::new().fg(class_color).bold(),
        ),
        Span::styled(request.tool.clone(), Style::new().bold()),
        Span::styled(format!("  {}", request.reason), Style::new().dim()),
    ])];
    let rows = wrap(&request.summary, width);
    let total = rows.len();
    lines.extend(
        rows.into_iter()
            .take(MAX_APPROVAL_SUMMARY_ROWS)
            .map(Line::raw),
    );
    if total > MAX_APPROVAL_SUMMARY_ROWS {
        lines.push(Line::styled(
            format!("… {} more lines", total - MAX_APPROVAL_SUMMARY_ROWS),
            Style::new().dim(),
        ));
    }
    lines.push(Line::from(vec![
        Span::styled("y", Style::new().green().bold()),
        Span::raw("/Enter approve   "),
        Span::styled("n", Style::new().red().bold()),
        Span::raw("/Esc reject"),
    ]));
    lines
}

fn status_line(app: &App) -> Line<'static> {
    let pct = (app.used_tokens * 100).checked_div(app.window).unwrap_or(0);
    let ctx_color = match pct {
        0..=64 => Color::Green,
        65..=84 => Color::Yellow,
        _ => Color::Red,
    };
    let mut spans = vec![
        Span::styled(" kotaro ", Style::new().add_modifier(Modifier::REVERSED)),
        if app.running {
            Span::raw(" ● working ").yellow()
        } else {
            Span::raw(" ○ idle ").dim()
        },
        Span::styled(
            format!(
                " ctx {}/{} ({pct}%) ",
                fmt_tokens(app.used_tokens),
                fmt_tokens(app.window)
            ),
            Style::new().fg(ctx_color),
        ),
    ];
    if app.scroll_back > 0 {
        spans.push(Span::raw(" ↑ scrolled (PgDn) ").cyan());
    }
    // Last, so a narrow terminal cuts the model name rather than the numbers.
    spans.push(Span::raw(format!(" {} ", short_model(&app.model))).dim());
    Line::from(spans)
}

/// `hf.co/org/Model-Q4_K_M` -> `Model-Q4_K_M`.
fn short_model(model: &str) -> &str {
    model.rsplit('/').next().unwrap_or(model)
}

fn fmt_tokens(n: u64) -> String {
    if n < 1000 {
        n.to_string()
    } else {
        format!("{:.1}k", n as f64 / 1000.0)
    }
}

pub(crate) fn feed_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let body_width = width.saturating_sub(2).max(8);
    let mut out: Vec<Line<'static>> = Vec::new();

    for entry in &app.feed {
        match entry {
            Entry::User(text) => {
                for (i, row) in wrap(text, body_width).into_iter().enumerate() {
                    let prefix = if i == 0 { "❯ " } else { "  " };
                    out.push(Line::from(vec![
                        Span::styled(prefix, Style::new().fg(Color::Cyan).bold()),
                        Span::styled(row, Style::new().bold()),
                    ]));
                }
            }
            Entry::Thinking { text, streaming } => {
                let dim = Style::new().dim().italic();
                if app.expand_tools {
                    out.push(Line::styled("· thinking", dim));
                    for row in wrap(text.trim(), body_width) {
                        out.push(Line::styled(format!("  {row}"), dim));
                    }
                } else {
                    let label = if *streaming { "thinking…" } else { "thought" };
                    out.push(Line::styled(
                        format!(
                            "· {label} ({} chars, ctrl+o to expand)",
                            text.chars().count()
                        ),
                        dim,
                    ));
                }
            }
            Entry::Assistant { text, streaming } => {
                let mut rows = wrap(text, body_width);
                if *streaming {
                    match rows.last_mut() {
                        Some(last) => last.push('▍'),
                        None => rows.push("▍".into()),
                    }
                }
                out.extend(rows.into_iter().map(|r| Line::raw(format!("  {r}"))));
            }
            Entry::Tool {
                name,
                arguments,
                outcome,
                ..
            } => {
                tool_lines(
                    &mut out,
                    name,
                    arguments,
                    outcome.as_ref(),
                    app.expand_tools,
                    width,
                );
            }
            Entry::Error(text) => {
                for (i, row) in wrap(text, body_width).into_iter().enumerate() {
                    let prefix = if i == 0 { "✗ " } else { "  " };
                    out.push(Line::styled(
                        format!("{prefix}{row}"),
                        Style::new().fg(Color::Red),
                    ));
                }
            }
            Entry::Notice(text) => {
                for (i, line) in text.lines().enumerate() {
                    let line = if i == 0 { format!("· {line}") } else { format!("  {line}") };
                    out.push(Line::styled(line, Style::new().dim().italic()));
                }
            }
        }
        out.push(Line::raw(""));
    }
    out
}

fn tool_lines(
    out: &mut Vec<Line<'static>>,
    name: &str,
    arguments: &str,
    outcome: Option<&crate::app::ToolOutcome>,
    expanded: bool,
    width: usize,
) {
    let args = truncate(
        &arguments.split_whitespace().collect::<Vec<_>>().join(" "),
        ARGS_PREVIEW_CHARS,
    );
    let mut header = vec![
        Span::raw("  ⚙ ").dim(),
        Span::styled(name.to_string(), Style::new().bold()),
        Span::raw(format!(" {args}")).dim(),
    ];
    match outcome {
        None => header.push(Span::raw(" …").yellow()),
        Some(o) => {
            header.push(if o.is_error {
                Span::raw(" ✗").red()
            } else {
                Span::raw(" ✓").green()
            });
            let n = o.output.lines().count();
            if !expanded && !o.is_error && n > 0 {
                header.push(Span::raw(format!(" ({n} lines)")).dim());
            }
        }
    }
    out.push(Line::from(header));

    let Some(o) = outcome else { return };
    let color = if o.is_error {
        Color::Red
    } else {
        Color::DarkGray
    };
    if expanded {
        let rows = wrap(&o.output, width.saturating_sub(6).max(8));
        let hidden = rows.len().saturating_sub(MAX_TOOL_OUTPUT_LINES);
        for row in rows.into_iter().take(MAX_TOOL_OUTPUT_LINES) {
            out.push(Line::styled(format!("    │ {row}"), Style::new().fg(color)));
        }
        if hidden > 0 {
            out.push(Line::styled(
                format!("    │ … {hidden} more lines"),
                Style::new().fg(color),
            ));
        }
    } else if o.is_error {
        let first = o.output.lines().next().unwrap_or("");
        out.push(Line::styled(
            format!("    ! {}", truncate(first, width.saturating_sub(6).max(8))),
            Style::new().fg(color),
        ));
    }
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let mut t: String = s.chars().take(max.saturating_sub(1)).collect();
    t.push('…');
    t
}

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.split('\n') {
        if line.is_empty() {
            out.push(String::new());
        } else {
            out.extend(
                textwrap::wrap(line, width.max(1))
                    .into_iter()
                    .map(|c| c.into_owned()),
            );
        }
    }
    out
}

/// Hard-wraps the input at `width` display columns and maps the char-index cursor to
/// a `(row, column)` inside the wrapped rows.
pub(crate) fn layout_input(
    text: &str,
    cursor: usize,
    width: usize,
) -> (Vec<String>, (usize, usize)) {
    let width = width.max(1);
    let mut rows = Vec::new();
    let mut row = String::new();
    let mut col = 0;
    let mut pos = None;

    for (i, ch) in text.chars().enumerate() {
        if ch == '\n' {
            if i == cursor {
                pos = Some((rows.len(), col));
            }
            rows.push(std::mem::take(&mut row));
            col = 0;
            continue;
        }
        let w = ch.width().unwrap_or(0);
        if col + w > width {
            rows.push(std::mem::take(&mut row));
            col = 0;
        }
        if i == cursor {
            pos = Some((rows.len(), col));
        }
        row.push(ch);
        col += w;
    }
    if col >= width {
        rows.push(std::mem::take(&mut row));
        col = 0;
    }
    let pos = pos.unwrap_or((rows.len(), col));
    rows.push(row);
    (rows, pos)
}

#[cfg(test)]
mod tests {
    use kotaro_core::EventKind;
    use ratatui::Terminal;
    use ratatui::backend::TestBackend;

    use super::*;

    fn screen(app: &mut App, w: u16, h: u16) -> String {
        let mut terminal = Terminal::new(TestBackend::new(w, h)).unwrap();
        terminal.draw(|f| render(f, app)).unwrap();
        let buf = terminal.backend().buffer();
        (0..h)
            .map(|y| (0..w).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n")
    }

    fn app() -> App {
        App::new("qwen-27b".into(), 32_000)
    }

    fn tool_call(app: &mut App, id: &str, output: &str, is_error: bool) {
        app.apply_event(&EventKind::ToolCall {
            call_id: id.into(),
            name: "scan".into(),
            arguments: "{\"host\": \"a.b\"}".into(),
        });
        app.apply_event(&EventKind::ToolResult {
            call_id: id.into(),
            name: "scan".into(),
            output: output.into(),
            is_error,
        });
    }

    #[test]
    fn layout_wraps_and_tracks_the_cursor() {
        let (rows, pos) = layout_input("abcdef", 4, 4);
        assert_eq!(rows, vec!["abcd", "ef"]);
        assert_eq!(pos, (1, 0));
        let (rows, pos) = layout_input("ab\ncd", 5, 10);
        assert_eq!(rows, vec!["ab", "cd"]);
        assert_eq!(pos, (1, 2));
    }

    #[test]
    fn layout_puts_the_cursor_on_a_fresh_row_when_the_line_is_full() {
        let (rows, pos) = layout_input("abcd", 4, 4);
        assert_eq!(rows, vec!["abcd", ""]);
        assert_eq!(pos, (1, 0));
        assert_eq!(layout_input("", 0, 4), (vec![String::new()], (0, 0)));
    }

    #[test]
    fn layout_counts_wide_chars_by_display_width() {
        let (rows, pos) = layout_input("日本語", 3, 4);
        assert_eq!(rows, vec!["日本", "語"]);
        assert_eq!(pos, (1, 2));
    }

    #[test]
    fn renders_conversation_and_status() {
        let mut a = app();
        a.begin_turn("scan the target".into());
        a.apply_event(&EventKind::AssistantDelta("Working on it".into()));
        a.apply_event(&EventKind::ContextStats { used_tokens: 8_000 });
        let s = screen(&mut a, 60, 12);
        assert!(s.contains("❯ scan the target"));
        assert!(s.contains("Working on it▍"));
        assert!(s.contains("qwen-27b"));
        assert!(s.contains("ctx 8.0k/32.0k (25%)"));
        assert!(s.contains("working"));
        assert!(s.contains("Esc to interrupt"));
    }

    #[test]
    fn tool_output_is_collapsed_until_toggled() {
        let mut a = app();
        tool_call(&mut a, "1", "line one\nline two", false);
        let collapsed = screen(&mut a, 60, 12);
        assert!(collapsed.contains("scan"));
        assert!(collapsed.contains("(2 lines)"));
        assert!(!collapsed.contains("line one"));

        a.expand_tools = true;
        let expanded = screen(&mut a, 60, 12);
        assert!(expanded.contains("│ line one"));
        assert!(expanded.contains("│ line two"));
    }

    #[test]
    fn collapsed_tool_errors_still_show_their_first_line() {
        let mut a = app();
        tool_call(&mut a, "1", "connection refused\nmore detail", true);
        let s = screen(&mut a, 60, 12);
        assert!(s.contains("! connection refused"));
        assert!(!s.contains("more detail"));
    }

    #[test]
    fn scrolling_back_reveals_older_lines_and_is_clamped() {
        let mut a = app();
        for i in 0..10 {
            a.begin_turn(format!("message {i}"));
            a.finish_turn(Ok(()));
        }
        let tail = screen(&mut a, 40, 10);
        assert!(tail.contains("message 9"));
        assert!(!tail.contains("message 0"));

        a.scroll_back = 1_000;
        let top = screen(&mut a, 80, 10);
        assert!(top.contains("message 0"));
        assert!(!top.contains("message 9"));
        assert!(a.scroll_back < 1_000);
        assert!(top.contains("scrolled"));
    }

    #[test]
    fn long_input_keeps_the_cursor_row_visible() {
        let mut a = app();
        a.input = (0..10)
            .map(|i| format!("row{i}"))
            .collect::<Vec<_>>()
            .join("\n");
        a.cursor = a.input.chars().count();
        let s = screen(&mut a, 40, 14);
        assert!(s.contains("row9"));
        assert!(!s.contains("row0"));
    }

    #[test]
    fn narrow_terminal_does_not_panic() {
        let mut a = app();
        a.begin_turn("a long message that has to wrap many times".into());
        tool_call(&mut a, "1", "x".repeat(200).as_str(), false);
        a.expand_tools = true;
        screen(&mut a, 12, 6);
        screen(&mut a, 1, 3);
    }

    #[test]
    fn status_keeps_state_and_context_when_the_model_name_is_long() {
        let mut a = App::new(
            "hf.co/some-org/A-Very-Long-Model-Name-Q4_K_M".into(),
            32_000,
        );
        a.used_tokens = 4;
        let s = screen(&mut a, 50, 8);
        let status = s.lines().last().unwrap();
        assert!(status.contains("idle"), "{status}");
        assert!(status.contains("ctx 4/32.0k (0%)"), "{status}");
        assert!(!status.contains("hf.co"), "{status}");
    }

    #[test]
    fn repeated_draws_on_one_terminal_show_the_reply_once() {
        let mut a = app();
        let mut terminal = Terminal::new(TestBackend::new(60, 12)).unwrap();
        let mut draw = |a: &mut App| {
            terminal.draw(|f| render(f, a)).unwrap();
            let buf = terminal.backend().buffer();
            (0..12u16)
                .map(|y| {
                    (0..60u16)
                        .map(|x| buf[(x, y)].symbol())
                        .collect::<String>()
                        .trim_end()
                        .to_string()
                })
                .collect::<Vec<_>>()
        };
        a.begin_turn("Say hi".into());
        draw(&mut a);
        a.apply_event(&EventKind::ContextStats { used_tokens: 4 });
        a.apply_event(&EventKind::AssistantDelta("Hi".into()));
        draw(&mut a);
        a.apply_event(&EventKind::AssistantDelta("!".into()));
        draw(&mut a);
        a.apply_event(&EventKind::AssistantMessage("Hi!".into()));
        a.apply_event(&EventKind::Finished { steps: 1 });
        a.finish_turn(Ok(()));
        let rows = draw(&mut a);
        let replies = rows.iter().filter(|r| r.contains("Hi!")).count();
        assert_eq!(replies, 1, "{rows:#?}");
    }

    #[test]
    fn thinking_is_collapsed_by_default_and_expands_with_the_toggle() {
        let mut a = app();
        a.apply_event(&EventKind::ThinkingDelta("step one".into()));
        a.apply_event(&EventKind::ThinkingDelta(" and two".into()));
        a.apply_event(&EventKind::AssistantDelta("Answer".into()));
        a.apply_event(&EventKind::AssistantMessage("Answer".into()));

        let text = |a: &App| {
            feed_lines(a, 60)
                .iter()
                .map(|l| {
                    l.spans
                        .iter()
                        .map(|s| s.content.as_ref())
                        .collect::<String>()
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let collapsed = text(&a);
        assert!(collapsed.contains("thought (16 chars"), "{collapsed}");
        assert!(!collapsed.contains("step one"));
        assert!(collapsed.contains("Answer"));

        a.expand_tools = true;
        assert!(text(&a).contains("step one and two"));
    }

    #[test]
    fn approval_panel_shows_command_class_and_choices() {
        let mut a = app();
        a.request_approval(kotaro_core::ApprovalRequest {
            call_id: "c1".into(),
            tool: "run".into(),
            summary: "rm -rf build".into(),
            class: kotaro_security::Class::Destructive,
            reason: "overwrites files".into(),
        });
        let mut terminal = Terminal::new(TestBackend::new(60, 14)).unwrap();
        terminal.draw(|f| render(f, &mut a)).unwrap();
        let buf = terminal.backend().buffer();
        let text: String = (0..14u16)
            .map(|y| (0..60u16).map(|x| buf[(x, y)].symbol()).collect::<String>())
            .collect::<Vec<_>>()
            .join("\n");
        for needle in [
            "approval needed",
            "[destructive]",
            "rm -rf build",
            "overwrites files",
            "approve",
            "reject",
        ] {
            assert!(text.contains(needle), "missing {needle:?} in\n{text}");
        }
    }

    #[test]
    fn long_approval_summaries_are_cut_with_a_count() {
        let request = kotaro_core::ApprovalRequest {
            call_id: "c".into(),
            tool: "run".into(),
            summary: (0..30)
                .map(|i| format!("line{i}"))
                .collect::<Vec<_>>()
                .join("\n"),
            class: kotaro_security::Class::Active,
            reason: "r".into(),
        };
        let lines = approval_lines(&request, 40);
        let text: Vec<String> = lines
            .iter()
            .map(|l| l.spans.iter().map(|s| s.content.as_ref()).collect())
            .collect();
        assert!(text.iter().any(|l| l.contains("24 more lines")), "{text:?}");
        assert!(lines.len() <= MAX_APPROVAL_SUMMARY_ROWS + 3);
    }

    fn plan(statuses: &[kotaro_memory::Status]) -> Vec<kotaro_memory::PlanTask> {
        statuses
            .iter()
            .enumerate()
            .map(|(i, s)| kotaro_memory::PlanTask {
                id: (i + 1).to_string(),
                title: format!("task {}", i + 1),
                status: *s,
                skill: None,
                done_when: None,
                note: None,
            })
            .collect()
    }

    #[test]
    fn plan_panel_shows_progress_and_can_be_hidden() {
        use kotaro_memory::Status::*;
        let mut a = app();
        a.apply_event(&EventKind::PlanChanged(plan(&[Done, InProgress, Pending])));
        let s = screen(&mut a, 70, 16);
        assert!(
            s.contains("plan 1/3")
                && s.contains("✓ 1 task 1")
                && s.contains("▶ 2 task 2")
                && s.contains("○ 3 task 3"),
            "{s}"
        );
        a.show_plan = false;
        assert!(!screen(&mut a, 70, 16).contains("task 2"));
    }

    #[test]
    fn long_plans_are_windowed_around_the_current_task() {
        use kotaro_memory::Status::*;
        let mut statuses = vec![Done; 20];
        statuses[15] = InProgress;
        statuses.extend([Pending; 5]);
        let mut a = app();
        a.apply_event(&EventKind::PlanChanged(plan(&statuses)));
        let rows = plan_lines(&a, 60);
        assert_eq!(rows.len(), MAX_PLAN_ROWS);
        let text: String = rows
            .iter()
            .map(|l| {
                l.spans
                    .iter()
                    .map(|s| s.content.as_ref())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert!(text.contains("▶ 16 task 16"), "{text}");
        assert!(!text.contains("task 1\n"));
    }

    #[test]
    fn question_modal_lists_options_with_recommendation() {
        use kotaro_tools::ask::{Choice, Question, QuestionKind};
        let mut a = app();
        a.request_answers(vec![Question {
            prompt: "Which target?".into(),
            kind: QuestionKind::Single,
            options: vec![
                Choice {
                    label: "app.example.com".into(),
                    description: Some("web".into()),
                    recommended: false,
                },
                Choice {
                    label: "api.example.com".into(),
                    description: None,
                    recommended: true,
                },
            ],
        }]);
        let s = screen(&mut a, 80, 16);
        for needle in [
            "question",
            "(1/1) Which target?",
            "1. app.example.com — web",
            "▸ 2. api.example.com  (recommended)",
            "3. Other…",
        ] {
            assert!(s.contains(needle), "missing {needle:?}\n{s}");
        }
    }
}
