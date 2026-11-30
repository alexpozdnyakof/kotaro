//! Terminal frontend. `App` holds all state and is driven by `AgentEvent`s and key
//! presses; `ui` only renders it. The event loop here wires both to the agent.

mod app;
mod ui;

use std::io;
use std::sync::Arc;
use std::time::Duration;

use kotaro_core::{Agent, AgentEvent};
use kotaro_llm::Message;
use ratatui::DefaultTerminal;
use ratatui::crossterm::event::{self, Event};
use tokio::sync::Mutex;
use tokio::sync::mpsc::{UnboundedReceiver, UnboundedSender, unbounded_channel};
use tokio::task::JoinHandle;

pub use app::{Action, App, Entry, ToolOutcome};

#[derive(Debug, Clone)]
pub struct TuiConfig {
    /// Shown in the status line.
    pub model: String,
    pub context_window: u64,
}

/// Runs the TUI until the user quits. Takes over the terminal and always restores it.
pub async fn run(
    agent: Agent,
    events: UnboundedReceiver<AgentEvent>,
    config: TuiConfig,
) -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, Arc::new(agent), events, config).await;
    ratatui::restore();
    result
}

async fn event_loop(
    terminal: &mut DefaultTerminal,
    agent: Arc<Agent>,
    mut events: UnboundedReceiver<AgentEvent>,
    config: TuiConfig,
) -> io::Result<()> {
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
                    Some(Action::Interrupt) => {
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
}
