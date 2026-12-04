//! Terminal frontend. `App` holds all state and is driven by `AgentEvent`s and key
//! presses; `ui` only renders it. The event loop here wires both to the agent.

mod app;
mod ask;
mod commands;
mod ui;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kotaro_core::session::{self, Record, SessionLog};
use kotaro_core::{Agent, AgentEvent, ApprovalRequest, Approver};
use kotaro_llm::Message;
use kotaro_tools::ask::{Asker, Question};
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

pub use app::{Action, App, Entry, ToolOutcome};
pub use ask::{AskOutcome, AskState};

#[derive(Clone)]
pub struct TuiConfig {
    /// Shown in the status line.
    pub model: String,
    pub context_window: u64,
    /// Where this session is recorded.
    pub session: Option<Arc<SessionLog>>,
    /// Where this project's sessions live, for `/sessions`.
    pub sessions_dir: Option<std::path::PathBuf>,
    /// Records of a session being resumed; shown in the feed and used as the history.
    pub resume: Vec<Record>,
}

/// An approval request together with the way back to the agent waiting on it.
pub struct PendingApproval {
    pub request: ApprovalRequest,
    pub reply: oneshot::Sender<bool>,
}

/// Forwards the agent's approval questions to the TUI. Give it to the agent's `Gate` and
/// pass the receiver to [`run`].
pub struct ChannelApprover {
    tx: UnboundedSender<PendingApproval>,
}

pub fn approval_channel() -> (ChannelApprover, UnboundedReceiver<PendingApproval>) {
    let (tx, rx) = unbounded_channel();
    (ChannelApprover { tx }, rx)
}

#[async_trait]
impl Approver for ChannelApprover {
    async fn approve(&self, request: ApprovalRequest) -> bool {
        let (reply, answer) = oneshot::channel();
        if self.tx.send(PendingApproval { request, reply }).is_err() {
            return false;
        }
        // A dropped sender (turn interrupted, TUI closed) counts as a rejection.
        answer.await.unwrap_or(false)
    }
}

/// Questions from `ask_user` together with the way back to the agent.
pub struct PendingQuestions {
    pub questions: Vec<Question>,
    pub reply: oneshot::Sender<Option<Vec<String>>>,
}

pub struct ChannelAsker {
    tx: UnboundedSender<PendingQuestions>,
}

pub fn question_channel() -> (ChannelAsker, UnboundedReceiver<PendingQuestions>) {
    let (tx, rx) = unbounded_channel();
    (ChannelAsker { tx }, rx)
}

#[async_trait]
impl Asker for ChannelAsker {
    async fn ask(&self, questions: Vec<Question>) -> Option<Vec<String>> {
        let (reply, answer) = oneshot::channel();
        self.tx.send(PendingQuestions { questions, reply }).ok()?;
        answer.await.ok().flatten()
    }
}

/// The receiving ends the event loop listens on.
pub struct Channels {
    pub approvals: UnboundedReceiver<PendingApproval>,
    pub questions: UnboundedReceiver<PendingQuestions>,
}

/// Runs the TUI until the user quits. Takes over the terminal and always restores it.
pub async fn run(
    agent: Agent,
    events: UnboundedReceiver<AgentEvent>,
    channels: Channels,
    config: TuiConfig,
) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, Arc::new(agent), events, channels, config).await;
    ratatui::restore();
    result
}

async fn event_loop(
    terminal: &mut DefaultTerminal,
    agent: Arc<Agent>,
    mut events: UnboundedReceiver<AgentEvent>,
    channels: Channels,
    config: TuiConfig,
) -> io::Result<()> {
    let Channels {
        mut approvals,
        mut questions,
    } = channels;
    let mut reply: Option<oneshot::Sender<bool>> = None;
    let mut answer_reply: Option<oneshot::Sender<Option<Vec<String>>>> = None;
    let mut app = App::new(config.model, config.context_window);
    app.set_sessions(
        config.sessions_dir,
        config.session.as_ref().map(|s| s.id()).unwrap_or_default(),
    );
    let log = config.session;
    let history = Arc::new(Mutex::new(Vec::<Message>::new()));
    if !config.resume.is_empty() {
        app.replay(&config.resume);
        *history.lock().await = session::last_history(&config.resume);
    }
    let (key_tx, mut key_rx) = unbounded_channel();
    let (done_tx, mut done_rx) = unbounded_channel::<Result<(), String>>();
    spawn_input_thread(key_tx);

    let mut turn: Option<(JoinHandle<()>, usize)> = None;

    loop {
        terminal.draw(|frame| ui::render(frame, &mut app))?;

        // Biased so that `done_rx` is only looked at when no agent events are pending.
        tokio::select! {
            biased;
            Some(ev) = key_rx.recv() => {
                let Event::Key(key) = ev else { continue };
                match app.on_key(key) {
                    Some(Action::Quit) => break,
                    Some(Action::Submit(text)) => {
                        if let Some(log) = &log {
                            log.user(&text);
                        }
                        let start_len = history.lock().await.len();
                        turn = Some((spawn_turn(&agent, &history, text, &done_tx), start_len));
                    }
                    Some(Action::Decide(approved)) => {
                        app.decide(approved);
                        if let Some(reply) = reply.take() {
                            let _ = reply.send(approved);
                        }
                    }
                    Some(Action::Answer(answers)) => {
                        if let Some(reply) = answer_reply.take() {
                            let _ = reply.send(answers);
                        }
                    }
                    Some(Action::Interrupt) => {
                        reply = None;
                        answer_reply = None;
                        if let Some((handle, start_len)) = turn.take() {
                            handle.abort();
                            // Pick up what the agent managed to emit before it was cut off.
                            drain_events(&mut app, &mut events, log.as_deref());
                            // An aborted turn can leave tool calls without results, which
                            // servers reject, so drop the whole turn from the history.
                            history.lock().await.truncate(start_len);
                            if let Some(log) = &log {
                                log.snapshot(&history.lock().await);
                            }
                            app.interrupted();
                        }
                    }
                    None => {}
                }
            }
            Some(pending) = questions.recv() => {
                app.request_answers(pending.questions);
                answer_reply = Some(pending.reply);
            }
            Some(pending) = approvals.recv() => {
                app.request_approval(pending.request);
                reply = Some(pending.reply);
            }
            Some(e) = events.recv() => {
                if let Some(log) = &log {
                    log.event(&e);
                }
                app.apply_agent_event(&e);
            }
            Some(result) = done_rx.recv() => {
                turn = None;
                complete_turn(&mut app, &mut events, result, log.as_deref());
                if let Some(log) = &log {
                    log.snapshot(&history.lock().await);
                }
            }
            else => break,
        }
    }
    Ok(())
}

fn drain_events(
    app: &mut App,
    events: &mut UnboundedReceiver<AgentEvent>,
    log: Option<&SessionLog>,
) {
    while let Ok(e) = events.try_recv() {
        if let Some(log) = log {
            log.event(&e);
        }
        app.apply_agent_event(&e);
    }
}

/// The turn result travels on a different channel than the agent's events, and `select!`
/// may see it first. Applying the events still queued ahead of it keeps the order the
/// agent produced them in; otherwise the final message lands after the stream was closed.
fn complete_turn(
    app: &mut App,
    events: &mut UnboundedReceiver<AgentEvent>,
    result: Result<(), String>,
    log: Option<&SessionLog>,
) {
    drain_events(app, events, log);
    app.finish_turn(result);
}

fn spawn_turn(
    agent: &Arc<Agent>,
    history: &Arc<Mutex<Vec<Message>>>,
    text: String,
    done: &UnboundedSender<Result<(), String>>,
) -> JoinHandle<()> {
    let (agent, history, done) = (agent.clone(), history.clone(), done.clone());
    tokio::spawn(async move {
        let mut history = history.lock().await;
        // `!command` runs a shell command for the user and does not call the model.
        let result = match text.strip_prefix('!') {
            Some(command) => agent.run_shell(&mut history, command).await,
            None => agent.run(&mut history, &text).await.map(|_| ()),
        }
        .map_err(|e| e.to_string());
        let _ = done.send(result);
    })
}

/// Blocking terminal reads go on their own thread; it exits once the receiver is gone.
fn spawn_input_thread(tx: UnboundedSender<Event>) {
    std::thread::spawn(move || {
        loop {
            match event::poll(Duration::from_millis(100)) {
                Ok(true) => match event::read() {
                    Ok(ev) => {
                        if tx.send(ev).is_err() {
                            break;
                        }
                    }
                    Err(_) => break,
                },
                Ok(false) if !tx.is_closed() => {}
                _ => break,
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use kotaro_core::EventKind;

    use super::*;

    fn event(kind: EventKind) -> AgentEvent {
        AgentEvent {
            agent_id: "main".into(),
            task_id: "t".into(),
            kind,
        }
    }

    #[test]
    fn events_queued_before_the_turn_result_are_applied_first() {
        let mut app = App::new("m".into(), 1000);
        app.begin_turn("hi".into());
        let (tx, mut rx) = unbounded_channel();
        for kind in [
            EventKind::AssistantDelta("Hi".into()),
            EventKind::AssistantDelta("!".into()),
            EventKind::AssistantMessage("Hi!".into()),
            EventKind::Finished { steps: 1 },
        ] {
            tx.send(event(kind)).unwrap();
        }
        // The first delta was handled before the result won the race.
        app.apply_event(&rx.try_recv().unwrap().kind);

        complete_turn(&mut app, &mut rx, Ok(()), None);

        assert_eq!(
            app.feed,
            vec![
                Entry::User("hi".into()),
                Entry::Assistant {
                    text: "Hi!".into(),
                    streaming: false
                },
            ]
        );
        assert!(!app.running);
    }

    fn request() -> ApprovalRequest {
        ApprovalRequest {
            call_id: "c1".into(),
            tool: "run".into(),
            summary: "nmap example.com".into(),
            class: kotaro_security::Class::Active,
            reason: "active action".into(),
        }
    }

    #[tokio::test]
    async fn channel_approver_returns_the_users_answer() {
        for answer in [true, false] {
            let (approver, mut rx) = approval_channel();
            let waiting = tokio::spawn(async move { approver.approve(request()).await });
            let pending = rx.recv().await.unwrap();
            assert_eq!(pending.request, request());
            pending.reply.send(answer).unwrap();
            assert_eq!(waiting.await.unwrap(), answer);
        }
    }

    #[tokio::test]
    async fn dropped_reply_counts_as_rejection() {
        let (approver, mut rx) = approval_channel();
        let waiting = tokio::spawn(async move { approver.approve(request()).await });
        drop(rx.recv().await.unwrap());
        assert!(!waiting.await.unwrap());
    }

    #[tokio::test]
    async fn closed_tui_counts_as_rejection() {
        let (approver, rx) = approval_channel();
        drop(rx);
        assert!(!approver.approve(request()).await);
    }

    #[tokio::test]
    async fn channel_asker_returns_answers_or_none() {
        use kotaro_tools::ask::{Question, QuestionKind};
        let q = vec![Question {
            prompt: "p".into(),
            kind: QuestionKind::Text,
            options: vec![],
        }];

        let (asker, mut rx) = question_channel();
        let qs = q.clone();
        let waiting = tokio::spawn(async move { asker.ask(qs).await });
        let pending = rx.recv().await.unwrap();
        assert_eq!(pending.questions, q);
        pending.reply.send(Some(vec!["x".into()])).unwrap();
        assert_eq!(waiting.await.unwrap(), Some(vec!["x".to_string()]));

        let (asker, mut rx) = question_channel();
        let qs = q.clone();
        let waiting = tokio::spawn(async move { asker.ask(qs).await });
        drop(rx.recv().await.unwrap());
        assert_eq!(waiting.await.unwrap(), None);

        let (asker, rx) = question_channel();
        drop(rx);
        assert_eq!(asker.ask(q).await, None);
    }
}
