use kotaro_core::session::Record;
use kotaro_core::{AgentEvent, ApprovalRequest, EventKind};
use kotaro_memory::PlanTask;
use kotaro_tools::ask::Question;

use crate::ask::{AskOutcome, AskState};
use crate::commands;
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

const PAGE: usize = 10;

#[derive(Debug, Clone, PartialEq)]
pub struct ToolOutcome {
    pub output: String,
    pub is_error: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Entry {
    User(String),
    Thinking {
        text: String,
        streaming: bool,
    },
    Assistant {
        text: String,
        streaming: bool,
    },
    Tool {
        call_id: String,
        name: String,
        arguments: String,
        outcome: Option<ToolOutcome>,
    },
    Error(String),
    Notice(String),
}

#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    Submit(String),
    Interrupt,
    Quit,
    /// Answer to the pending approval request.
    Decide(bool),
    /// Answers to the pending questions, or `None` if the user declined.
    Answer(Option<Vec<String>>),
}

pub struct App {
    pub feed: Vec<Entry>,
    pub input: String,
    /// Cursor position in chars, not bytes.
    pub cursor: usize,
    /// Lines scrolled up from the tail; 0 follows new output.
    pub scroll_back: usize,
    pub running: bool,
    pub expand_tools: bool,
    /// An action waiting for the user to approve or reject it.
    pub approval: Option<ApprovalRequest>,
    /// Questions from `ask_user` waiting for answers.
    pub ask: Option<AskState>,
    pub plan: Vec<PlanTask>,
    pub show_plan: bool,
    pub used_tokens: u64,
    pub window: u64,
    pub model: String,
    sent: Vec<String>,
    sent_pos: Option<usize>,
    draft: String,
    sessions_dir: Option<std::path::PathBuf>,
    session_id: String,
}

impl App {
    pub fn new(model: String, window: u64) -> Self {
        Self {
            feed: Vec::new(),
            input: String::new(),
            cursor: 0,
            scroll_back: 0,
            running: false,
            expand_tools: false,
            approval: None,
            ask: None,
            plan: Vec::new(),
            show_plan: true,
            used_tokens: 0,
            window,
            model,
            sent: Vec::new(),
            sent_pos: None,
            draft: String::new(),
            sessions_dir: None,
            session_id: String::new(),
        }
    }

    /// Tells `/sessions` where to look and which session is the current one.
    pub fn set_sessions(&mut self, dir: Option<std::path::PathBuf>, current: String) {
        self.sessions_dir = dir;
        self.session_id = current;
    }

    /// Applies an event from any agent. The main agent drives the feed; a sub-agent only
    /// leaves a one-line trace per tool call, so its streaming text, plan view and
    /// `Finished` cannot disturb the main conversation.
    pub fn apply_agent_event(&mut self, event: &AgentEvent) {
        if event.agent_id == "main" {
            return self.apply_event(&event.kind);
        }
        let id = &event.agent_id;
        match &event.kind {
            EventKind::ToolCall {
                name, arguments, ..
            } => {
                let args: String = arguments.chars().take(80).collect();
                self.close_streaming();
                self.feed
                    .push(Entry::Notice(format!("↳ {id}: {name} {args}")));
            }
            EventKind::ToolResult {
                name,
                is_error: true,
                ..
            } => self
                .feed
                .push(Entry::Notice(format!("↳ {id}: {name} failed"))),
            EventKind::InjectionFlagged { .. } => self.apply_event(&event.kind),
            _ => {}
        }
    }

    pub fn apply_event(&mut self, kind: &EventKind) {
        match kind {
            EventKind::ThinkingDelta(t) => match self.feed.last_mut() {
                Some(Entry::Thinking {
                    text,
                    streaming: true,
                }) => text.push_str(t),
                _ => self.feed.push(Entry::Thinking {
                    text: t.clone(),
                    streaming: true,
                }),
            },
            EventKind::AssistantDelta(t) => match self.feed.last_mut() {
                Some(Entry::Assistant {
                    text,
                    streaming: true,
                }) => text.push_str(t),
                _ => {
                    self.close_streaming();
                    self.feed.push(Entry::Assistant {
                        text: t.clone(),
                        streaming: true,
                    });
                }
            },
            EventKind::AssistantMessage(t) => self.finish_assistant(t),
            EventKind::ToolCall {
                call_id,
                name,
                arguments,
            } => {
                self.close_streaming();
                self.feed.push(Entry::Tool {
                    call_id: call_id.clone(),
                    name: name.clone(),
                    arguments: arguments.clone(),
                    outcome: None,
                });
            }
            EventKind::ToolResult {
                call_id,
                output,
                is_error,
                ..
            } => {
                let slot = self.feed.iter_mut().rev().find_map(|e| match e {
                    Entry::Tool {
                        call_id: id,
                        outcome,
                        ..
                    } if id == call_id => Some(outcome),
                    _ => None,
                });
                if let Some(outcome) = slot {
                    *outcome = Some(ToolOutcome {
                        output: output.clone(),
                        is_error: *is_error,
                    });
                }
            }
            EventKind::InjectionFlagged { tool, reasons } => self.feed.push(Entry::Error(format!(
                "possible prompt injection in the output of `{tool}`: {}. Quarantined; the next action will ask for approval.",
                reasons.join("; ")
            ))),
            EventKind::Compacted { before_tokens, after_tokens } => self.feed.push(Entry::Notice(format!(
                "context compacted: ~{before_tokens} → ~{after_tokens} tokens"
            ))),
            EventKind::PlanChanged(plan) => self.plan = plan.clone(),
            EventKind::ContextStats { used_tokens } => self.used_tokens = *used_tokens,
            EventKind::Finished { .. } => self.close_streaming(),
        }
    }

    /// The final text replaces whatever was streamed, because the agent may have stripped
    /// embedded tool-call blocks from it. Empty final text removes the streamed entry.
    fn finish_assistant(&mut self, final_text: &str) {
        let streaming_last = matches!(
            self.feed.last(),
            Some(Entry::Assistant {
                streaming: true,
                ..
            })
        );
        match (streaming_last, final_text.is_empty()) {
            (true, true) => {
                self.feed.pop();
            }
            (true, false) => {
                if let Some(Entry::Assistant { text, streaming }) = self.feed.last_mut() {
                    *text = final_text.to_string();
                    *streaming = false;
                }
            }
            (false, false) => self.feed.push(Entry::Assistant {
                text: final_text.to_string(),
                streaming: false,
            }),
            (false, true) => {}
        }
    }

    fn close_streaming(&mut self) {
        if let Some(Entry::Assistant { streaming, .. } | Entry::Thinking { streaming, .. }) =
            self.feed.last_mut()
        {
            *streaming = false;
        }
    }

    pub fn begin_turn(&mut self, text: String) {
        self.feed.push(Entry::User(text));
        self.running = true;
        self.scroll_back = 0;
    }

    pub fn finish_turn(&mut self, result: Result<(), String>) {
        self.running = false;
        self.close_streaming();
        if let Err(e) = result {
            self.feed.push(Entry::Error(e));
        }
    }

    /// Rebuilds the feed from a recorded session so earlier steps can be scrolled through.
    pub fn replay(&mut self, records: &[Record]) {
        for record in records {
            match record {
                Record::User { text } => self.feed.push(Entry::User(text.clone())),
                Record::Event(e) => self.apply_agent_event(e),
                Record::Meta { .. } | Record::Provider { .. } | Record::History { .. } => {}
            }
        }
        self.close_streaming();
        self.feed.push(Entry::Notice("session resumed".into()));
    }

    pub fn request_approval(&mut self, request: ApprovalRequest) {
        self.approval = Some(request);
        self.scroll_back = 0;
    }

    /// Records the answer in the feed and clears the prompt.
    pub fn decide(&mut self, approved: bool) {
        if self.approval.take().is_some() {
            let note = if approved { "approved" } else { "rejected" };
            self.feed.push(Entry::Notice(note.into()));
        }
    }

    pub fn request_answers(&mut self, questions: Vec<Question>) {
        self.ask = Some(AskState::new(questions));
        self.scroll_back = 0;
    }

    pub fn interrupted(&mut self) {
        self.approval = None;
        self.ask = None;
        self.running = false;
        self.close_streaming();
        self.feed.push(Entry::Notice("interrupted".into()));
    }

    pub fn on_key(&mut self, key: KeyEvent) -> Option<Action> {
        if key.kind == KeyEventKind::Release {
            return None;
        }
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        if let Some(ask) = &mut self.ask {
            return match ask.on_key(key) {
                AskOutcome::Pending => None,
                AskOutcome::Interrupt => Some(Action::Interrupt),
                AskOutcome::Cancelled => {
                    self.ask = None;
                    self.feed.push(Entry::Notice("question dismissed".into()));
                    Some(Action::Answer(None))
                }
                AskOutcome::Done(answers) => {
                    let ask = self.ask.take().expect("checked above");
                    let summary = ask
                        .questions
                        .iter()
                        .zip(&answers)
                        .map(|(q, a)| format!("{} → {a}", q.prompt))
                        .collect::<Vec<_>>()
                        .join("\n");
                    self.feed.push(Entry::Notice(summary));
                    Some(Action::Answer(Some(answers)))
                }
            };
        }
        // While an action waits for approval the keyboard answers only that question.
        if self.approval.is_some() {
            return match key.code {
                KeyCode::Char('y' | 'Y') | KeyCode::Enter => Some(Action::Decide(true)),
                KeyCode::Char('n' | 'N') | KeyCode::Esc => Some(Action::Decide(false)),
                KeyCode::Char('c') if ctrl => Some(Action::Interrupt),
                _ => None,
            };
        }
        let alt = key.modifiers.contains(KeyModifiers::ALT);
        let shift = key.modifiers.contains(KeyModifiers::SHIFT);

        match key.code {
            KeyCode::Char('c') if ctrl => {
                return Some(if self.running {
                    Action::Interrupt
                } else {
                    Action::Quit
                });
            }
            KeyCode::Char('d') if ctrl && self.input.is_empty() => return Some(Action::Quit),
            KeyCode::Esc if self.running => return Some(Action::Interrupt),
            KeyCode::Char('o') if ctrl => self.expand_tools = !self.expand_tools,
            KeyCode::Char('t') if ctrl => self.show_plan = !self.show_plan,
            KeyCode::Char('j') if ctrl => self.insert('\n'),
            KeyCode::Char('u') if ctrl => {
                self.input.clear();
                self.cursor = 0;
            }
            KeyCode::Char('a') if ctrl => self.cursor = 0,
            KeyCode::Char('e') if ctrl => self.cursor = self.len(),
            KeyCode::Enter if alt || shift => self.insert('\n'),
            KeyCode::Enter => return self.submit(),
            KeyCode::Char(c) if !ctrl && !alt => self.insert(c),
            KeyCode::Backspace if self.cursor > 0 => {
                self.cursor -= 1;
                self.input.remove(self.byte_index(self.cursor));
            }
            KeyCode::Delete if self.cursor < self.len() => {
                self.input.remove(self.byte_index(self.cursor));
            }
            KeyCode::Left => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Right => self.cursor = (self.cursor + 1).min(self.len()),
            KeyCode::Home => self.cursor = 0,
            KeyCode::End => self.cursor = self.len(),
            KeyCode::Up if !self.input.contains('\n') => self.history_prev(),
            KeyCode::Down if !self.input.contains('\n') => self.history_next(),
            KeyCode::PageUp => self.scroll_back += PAGE,
            KeyCode::PageDown => self.scroll_back = self.scroll_back.saturating_sub(PAGE),
            _ => {}
        }
        None
    }

    fn len(&self) -> usize {
        self.input.chars().count()
    }

    fn byte_index(&self, char_index: usize) -> usize {
        self.input
            .char_indices()
            .nth(char_index)
            .map_or(self.input.len(), |(i, _)| i)
    }

    fn insert(&mut self, c: char) {
        self.input.insert(self.byte_index(self.cursor), c);
        self.cursor += 1;
        self.sent_pos = None;
    }

    fn submit(&mut self) -> Option<Action> {
        let text = self.input.trim().to_string();
        if self.running || text.is_empty() {
            return None;
        }
        if self.sent.last() != Some(&text) {
            self.sent.push(text.clone());
        }
        self.input.clear();
        self.cursor = 0;
        self.sent_pos = None;
        if let Some(command) = commands::parse(&text) {
            self.feed.push(Entry::User(text));
            self.scroll_back = 0;
            let output = self.run_command(command);
            self.feed.push(Entry::Notice(output));
            return None;
        }
        self.begin_turn(text.clone());
        Some(Action::Submit(text))
    }

    fn run_command(&self, command: commands::Parsed) -> String {
        match command {
            commands::Parsed::Help => commands::help(),
            commands::Parsed::Unknown(name) => commands::unknown(&name),
            commands::Parsed::Sessions => match &self.sessions_dir {
                Some(dir) => {
                    commands::sessions_listing(&kotaro_core::session::list(dir), &self.session_id)
                }
                None => "sessions are not recorded in this run".into(),
            },
        }
    }

    fn history_prev(&mut self) {
        let next = match self.sent_pos {
            None if self.sent.is_empty() => return,
            None => {
                self.draft = std::mem::take(&mut self.input);
                self.sent.len() - 1
            }
            Some(i) => i.saturating_sub(1),
        };
        self.recall(next);
    }

    fn history_next(&mut self) {
        let Some(i) = self.sent_pos else { return };
        if i + 1 < self.sent.len() {
            self.recall(i + 1);
        } else {
            self.sent_pos = None;
            self.input = std::mem::take(&mut self.draft);
            self.cursor = self.len();
        }
    }

    fn recall(&mut self, index: usize) {
        self.sent_pos = Some(index);
        self.input = self.sent[index].clone();
        self.cursor = self.len();
    }
}

#[cfg(test)]
mod tests {
    use ratatui::crossterm::event::{KeyEventKind, KeyEventState};

    use super::*;

    fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
        KeyEvent {
            code,
            modifiers,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn press(app: &mut App, code: KeyCode) -> Option<Action> {
        app.on_key(key(code, KeyModifiers::NONE))
    }

    fn type_text(app: &mut App, text: &str) {
        for c in text.chars() {
            press(app, KeyCode::Char(c));
        }
    }

    fn app() -> App {
        App::new("m".into(), 1000)
    }

    #[test]
    fn enter_submits_trimmed_text_and_starts_a_turn() {
        let mut a = app();
        type_text(&mut a, " hi ");
        let action = press(&mut a, KeyCode::Enter);
        assert_eq!(action, Some(Action::Submit("hi".into())));
        assert!(a.running);
        assert!(a.input.is_empty());
        assert_eq!(a.feed, vec![Entry::User("hi".into())]);
    }

    #[test]
    fn a_slash_command_is_answered_locally_without_starting_a_turn() {
        let mut a = app();
        type_text(&mut a, "/help");
        let action = press(&mut a, KeyCode::Enter);
        assert_eq!(action, None);
        assert!(!a.running);
        assert_eq!(a.feed[0], Entry::User("/help".into()));
        assert!(matches!(&a.feed[1], Entry::Notice(t) if t.contains("/sessions")));

        type_text(&mut a, "/nope");
        assert_eq!(press(&mut a, KeyCode::Enter), None);
        assert!(matches!(a.feed.last(), Some(Entry::Notice(t)) if t.contains("unknown command /nope")));
    }

    #[test]
    fn sessions_command_lists_the_project_sessions() {
        let dir = tempfile::tempdir().unwrap();
        let log = kotaro_core::session::SessionLog::create(dir.path(), "qwen").unwrap();
        log.user("first question");
        let mut a = app();
        a.set_sessions(Some(dir.path().to_path_buf()), log.id());
        type_text(&mut a, "/sessions");
        press(&mut a, KeyCode::Enter);
        let Some(Entry::Notice(text)) = a.feed.last() else {
            panic!("no listing: {:?}", a.feed)
        };
        assert!(text.contains(&log.id()) && text.contains("first question"), "{text}");
        assert!(text.contains(&format!("* {}", log.id())), "{text}");
    }

    #[test]
    fn a_path_is_sent_to_the_model_not_run_as_a_command() {
        let mut a = app();
        type_text(&mut a, "/etc/hosts looks odd");
        assert_eq!(
            press(&mut a, KeyCode::Enter),
            Some(Action::Submit("/etc/hosts looks odd".into()))
        );
    }

    #[test]
    fn empty_input_and_running_turn_do_not_submit() {
        let mut a = app();
        assert_eq!(press(&mut a, KeyCode::Enter), None);
        type_text(&mut a, "x");
        press(&mut a, KeyCode::Enter);
        type_text(&mut a, "second");
        assert_eq!(press(&mut a, KeyCode::Enter), None);
        assert_eq!(a.input, "second");
    }

    #[test]
    fn alt_enter_and_ctrl_j_insert_newlines() {
        let mut a = app();
        type_text(&mut a, "a");
        a.on_key(key(KeyCode::Enter, KeyModifiers::ALT));
        type_text(&mut a, "b");
        a.on_key(key(KeyCode::Char('j'), KeyModifiers::CONTROL));
        assert_eq!(a.input, "a\nb\n");
    }

    #[test]
    fn ctrl_c_interrupts_a_running_turn_and_quits_otherwise() {
        let mut a = app();
        let ctrl_c = key(KeyCode::Char('c'), KeyModifiers::CONTROL);
        assert_eq!(a.on_key(ctrl_c), Some(Action::Quit));
        a.running = true;
        assert_eq!(a.on_key(ctrl_c), Some(Action::Interrupt));
        assert_eq!(press(&mut a, KeyCode::Esc), Some(Action::Interrupt));
    }

    #[test]
    fn editing_handles_multibyte_chars() {
        let mut a = app();
        type_text(&mut a, "привет");
        press(&mut a, KeyCode::Left);
        press(&mut a, KeyCode::Backspace);
        assert_eq!(a.input, "привт");
        press(&mut a, KeyCode::Home);
        press(&mut a, KeyCode::Delete);
        assert_eq!(a.input, "ривт");
        press(&mut a, KeyCode::End);
        type_text(&mut a, "ы");
        assert_eq!(a.input, "ривты");
    }

    #[test]
    fn up_and_down_walk_sent_history_and_restore_the_draft() {
        let mut a = app();
        for t in ["one", "two"] {
            type_text(&mut a, t);
            press(&mut a, KeyCode::Enter);
            a.finish_turn(Ok(()));
        }
        type_text(&mut a, "draft");
        press(&mut a, KeyCode::Up);
        assert_eq!(a.input, "two");
        press(&mut a, KeyCode::Up);
        assert_eq!(a.input, "one");
        press(&mut a, KeyCode::Up);
        assert_eq!(a.input, "one");
        press(&mut a, KeyCode::Down);
        assert_eq!(a.input, "two");
        press(&mut a, KeyCode::Down);
        assert_eq!(a.input, "draft");
    }

    #[test]
    fn page_keys_scroll_and_ctrl_o_toggles_tool_output() {
        let mut a = app();
        press(&mut a, KeyCode::PageUp);
        assert_eq!(a.scroll_back, PAGE);
        press(&mut a, KeyCode::PageDown);
        press(&mut a, KeyCode::PageDown);
        assert_eq!(a.scroll_back, 0);
        a.on_key(key(KeyCode::Char('o'), KeyModifiers::CONTROL));
        assert!(a.expand_tools);
    }

    #[test]
    fn deltas_merge_into_one_entry_and_the_final_message_replaces_them() {
        let mut a = app();
        a.apply_event(&EventKind::AssistantDelta("he".into()));
        a.apply_event(&EventKind::AssistantDelta("llo <tool_call>".into()));
        a.apply_event(&EventKind::AssistantMessage("hello".into()));
        assert_eq!(
            a.feed,
            vec![Entry::Assistant {
                text: "hello".into(),
                streaming: false
            }]
        );
    }

    #[test]
    fn empty_final_message_drops_the_streamed_entry() {
        let mut a = app();
        a.apply_event(&EventKind::AssistantDelta(
            "<tool_call>{}</tool_call>".into(),
        ));
        a.apply_event(&EventKind::AssistantMessage(String::new()));
        assert!(a.feed.is_empty());
    }

    #[test]
    fn tool_results_attach_to_their_call() {
        let mut a = app();
        for id in ["a", "b"] {
            a.apply_event(&EventKind::ToolCall {
                call_id: id.into(),
                name: "t".into(),
                arguments: "{}".into(),
            });
        }
        a.apply_event(&EventKind::ToolResult {
            call_id: "a".into(),
            name: "t".into(),
            output: "out".into(),
            is_error: true,
        });
        assert!(
            matches!(&a.feed[0], Entry::Tool { outcome: Some(o), .. } if o.output == "out" && o.is_error)
        );
        assert!(matches!(&a.feed[1], Entry::Tool { outcome: None, .. }));
    }

    #[test]
    fn failed_and_interrupted_turns_leave_a_note_and_unblock_input() {
        let mut a = app();
        a.begin_turn("x".into());
        a.finish_turn(Err("boom".into()));
        assert!(!a.running);
        assert_eq!(a.feed.last(), Some(&Entry::Error("boom".into())));
        a.begin_turn("y".into());
        a.interrupted();
        assert!(!a.running);
        assert_eq!(a.feed.last(), Some(&Entry::Notice("interrupted".into())));
    }

    fn request() -> ApprovalRequest {
        ApprovalRequest {
            call_id: "c1".into(),
            tool: "run".into(),
            summary: "rm -rf build".into(),
            class: kotaro_security::Class::Destructive,
            reason: "destructive action".into(),
        }
    }

    #[test]
    fn approval_keys_answer_only_the_question() {
        let mut a = app();
        a.running = true;
        a.request_approval(request());
        // Typing must not leak into the input box while a prompt is open.
        assert_eq!(press(&mut a, KeyCode::Char('x')), None);
        assert_eq!(press(&mut a, KeyCode::Enter), Some(Action::Decide(true)));
        assert_eq!(
            press(&mut a, KeyCode::Char('y')),
            Some(Action::Decide(true))
        );
        assert_eq!(
            press(&mut a, KeyCode::Char('n')),
            Some(Action::Decide(false))
        );
        assert_eq!(press(&mut a, KeyCode::Esc), Some(Action::Decide(false)));
        assert!(a.input.is_empty());
        assert_eq!(
            a.on_key(key(KeyCode::Char('c'), KeyModifiers::CONTROL)),
            Some(Action::Interrupt)
        );
    }

    #[test]
    fn deciding_clears_the_prompt_and_leaves_a_note() {
        let mut a = app();
        a.request_approval(request());
        a.decide(false);
        assert!(a.approval.is_none());
        assert_eq!(a.feed.last(), Some(&Entry::Notice("rejected".into())));
        // A stray second decision does nothing.
        a.decide(true);
        assert_eq!(a.feed.len(), 1);
    }

    #[test]
    fn interrupting_drops_a_pending_approval() {
        let mut a = app();
        a.running = true;
        a.request_approval(request());
        a.interrupted();
        assert!(a.approval.is_none());
    }

    #[test]
    fn replay_rebuilds_the_feed_from_a_recorded_session() {
        let ev = |kind| {
            Record::Event(AgentEvent {
                agent_id: "main".into(),
                task_id: "t".into(),
                kind,
            })
        };
        let records = vec![
            Record::Meta {
                model: "m".into(),
                started_ms: 1,
            },
            Record::User {
                text: "scan it".into(),
            },
            ev(EventKind::ToolCall {
                call_id: "c1".into(),
                name: "run".into(),
                arguments: "{}".into(),
            }),
            ev(EventKind::ToolResult {
                call_id: "c1".into(),
                name: "run".into(),
                output: "ok".into(),
                is_error: false,
            }),
            ev(EventKind::AssistantMessage("All clear.".into())),
            ev(EventKind::Finished { steps: 2 }),
            Record::History { messages: vec![] },
        ];
        let mut a = app();
        a.replay(&records);
        assert_eq!(a.feed[0], Entry::User("scan it".into()));
        assert!(matches!(&a.feed[1], Entry::Tool { outcome: Some(o), .. } if o.output == "ok"));
        assert_eq!(
            a.feed[2],
            Entry::Assistant {
                text: "All clear.".into(),
                streaming: false
            }
        );
        assert_eq!(
            a.feed.last(),
            Some(&Entry::Notice("session resumed".into()))
        );
        assert!(!a.running);
    }

    #[test]
    fn sub_agent_events_leave_a_trace_without_disturbing_the_main_feed() {
        let ev = |agent: &str, kind| AgentEvent {
            agent_id: agent.into(),
            task_id: "t".into(),
            kind,
        };
        let mut app = App::new("m".into(), 1000);
        app.begin_turn("go".into());
        app.apply_agent_event(&ev("main", EventKind::AssistantDelta("Working".into())));
        for kind in [
            EventKind::AssistantDelta("sub text".into()),
            EventKind::ToolCall {
                call_id: "c".into(),
                name: "read_file".into(),
                arguments: "{}".into(),
            },
            EventKind::ContextStats { used_tokens: 999 },
            EventKind::Finished { steps: 3 },
        ] {
            app.apply_agent_event(&ev("sub-1", kind));
        }
        app.apply_agent_event(&ev("main", EventKind::AssistantDelta(" on it".into())));

        assert!(matches!(&app.feed[1], Entry::Assistant { text, .. } if text == "Working"));
        assert!(
            matches!(&app.feed[2], Entry::Notice(n) if n.starts_with("↳ sub-1: read_file")),
            "{:?}",
            app.feed
        );
        assert!(
            !app.feed
                .iter()
                .any(|e| matches!(e, Entry::Assistant { text, .. } if text.contains("sub text")))
        );
        assert_ne!(app.used_tokens, 999);
    }
}
