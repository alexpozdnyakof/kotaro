//! Terminal frontend. `App` holds all state and is driven by `AgentEvent`s and key
//! presses; `ui` only renders it. The event loop here wires both to the agent.

mod app;
mod ui;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use kotaro_core::{Agent, AgentEvent, ApprovalRequest, Approver};
use kotaro_llm::Message;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event};
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::sync::{Mutex, oneshot};
use tokio::task::JoinHandle;

pub use app::{Action, App, Entry, ToolOutcome};

#[derive(Debug, Clone)]
pub struct TuiConfig {
    /// Shown in the status line.
    pub model: String,
    pub context_window: u64,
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

/// Runs the TUI until the user quits. Takes over the terminal and always restores it.
pub async fn run(
    agent: Agent,
    events: UnboundedReceiver<AgentEvent>,
    approvals: UnboundedReceiver<PendingApproval>,
    config: TuiConfig,
) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, Arc::new(agent), events, approvals, config).await;
    ratatui::restore();
    result
}

async fn event_loop(
    terminal: &mut DefaultTerminal,
    agent: Arc<Agent>,
    mut events: UnboundedReceiver<AgentEvent>,
    mut approvals: UnboundedReceiver<PendingApproval>,
    config: TuiConfig,
) -> io::Result<()> {
    let mut reply: Option<oneshot::Sender<bool>> = None;
    let mut app = App::new(config.model, config.context_window);
    let history = Arc::new(Mutex::new(Vec::<Message>::new()));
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
                        let start_len = history.lock().await.len();
                        turn = Some((spawn_turn(&agent, &history, text, &done_tx), start_len));
                    }
                    Some(Action::Decide(approved)) => {
                        app.decide(approved);
                        if let Some(reply) = reply.take() {
                            let _ = reply.send(approved);
                        }
                    }
                    Some(Action::Interrupt) => {
                        reply = None;
                        if let Some((handle, start_len)) = turn.take() {
                            handle.abort();
                            // Pick up what the agent managed to emit before it was cut off.
                            drain_events(&mut app, &mut events);
                            // An aborted turn can leave tool calls without results, which
                            // servers reject, so drop the whole turn from the history.
                            history.lock().await.truncate(start_len);
                            app.interrupted();
                        }
                    }
                    None => {}
                }
            }
            Some(pending) = approvals.recv() => {
                app.request_approval(pending.request);
                reply = Some(pending.reply);
            }
            Some(e) = events.recv() => app.apply_event(&e.kind),
            Some(result) = done_rx.recv() => {
                turn = None;
                complete_turn(&mut app, &mut events, result);
            }
            else => break,
        }
    }
    Ok(())
}

fn drain_events(app: &mut App, events: &mut UnboundedReceiver<AgentEvent>) {
    while let Ok(e) = events.try_recv() {
        app.apply_event(&e.kind);
    }
}

/// The turn result travels on a different channel than the agent's events, and `select!`
/// may see it first. Applying the events still queued ahead of it keeps the order the
/// agent produced them in; otherwise the final message lands after the stream was closed.
fn complete_turn(
    app: &mut App,
    events: &mut UnboundedReceiver<AgentEvent>,
    result: Result<(), String>,
) {
    drain_events(app, events);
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
        let result = agent
            .run(&mut history, &text)
            .await
            .map(|_| ())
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

        complete_turn(&mut app, &mut rx, Ok(()));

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
}
