//! State machine for the `ask_user` modal: walks through a batch of questions.

use kotaro_tools::ask::{Question, QuestionKind};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AskState {
    pub questions: Vec<Question>,
    pub index: usize,
    answers: Vec<String>,
    /// Highlighted row; for choice questions the last row is "Other…".
    pub cursor: usize,
    pub checked: Vec<bool>,
    /// Free text being typed, either for a text question or for "Other".
    pub typing: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AskOutcome {
    Pending,
    Done(Vec<String>),
    Cancelled,
    Interrupt,
}

impl AskState {
    pub fn new(questions: Vec<Question>) -> Self {
        let mut s = Self {
            questions,
            index: 0,
            answers: Vec::new(),
            cursor: 0,
            checked: Vec::new(),
            typing: None,
        };
        s.enter_question();
        s
    }

    pub fn current(&self) -> &Question {
        &self.questions[self.index]
    }

    /// Rows shown for the current question (choices plus "Other…" for choice questions).
    pub fn rows(&self) -> Vec<String> {
        let q = self.current();
        match q.kind {
            QuestionKind::YesNo => vec!["Yes".into(), "No".into()],
            QuestionKind::Text => Vec::new(),
            _ => q
                .options
                .iter()
                .map(|o| o.label.clone())
                .chain(std::iter::once("Other…".to_string()))
                .collect(),
        }
    }

    fn enter_question(&mut self) {
        let q = &self.questions[self.index];
        self.cursor = q.options.iter().position(|o| o.recommended).unwrap_or(0);
        self.checked = q
            .options
            .iter()
            .map(|o| o.recommended && q.kind == QuestionKind::Multi)
            .collect();
        self.typing = (q.kind == QuestionKind::Text).then(String::new);
    }

    fn answer(&mut self, text: String) -> AskOutcome {
        self.answers.push(text);
        self.index += 1;
        if self.index >= self.questions.len() {
            return AskOutcome::Done(std::mem::take(&mut self.answers));
        }
        self.enter_question();
        AskOutcome::Pending
    }

    pub fn on_key(&mut self, key: KeyEvent) -> AskOutcome {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            return AskOutcome::Interrupt;
        }
        if let Some(buf) = &mut self.typing {
            return match key.code {
                KeyCode::Char(c) => {
                    buf.push(c);
                    AskOutcome::Pending
                }
                KeyCode::Backspace => {
                    buf.pop();
                    AskOutcome::Pending
                }
                KeyCode::Enter if !buf.trim().is_empty() => {
                    let text = buf.trim().to_string();
                    self.typing = None;
                    // For "Other" in a multi question, the typed text joins the checked labels.
                    let q = self.current().clone();
                    if q.kind == QuestionKind::Multi {
                        let mut parts: Vec<String> = self.checked_labels();
                        parts.push(text);
                        return self.answer(parts.join(", "));
                    }
                    self.answer(text)
                }
                KeyCode::Esc if self.current().kind == QuestionKind::Text => AskOutcome::Cancelled,
                KeyCode::Esc => {
                    self.typing = None;
                    AskOutcome::Pending
                }
                _ => AskOutcome::Pending,
            };
        }

        let rows = self.rows().len();
        match key.code {
            KeyCode::Esc => AskOutcome::Cancelled,
            KeyCode::Up | KeyCode::Char('k') => {
                self.cursor = self.cursor.saturating_sub(1);
                AskOutcome::Pending
            }
            KeyCode::Down | KeyCode::Char('j') => {
                self.cursor = (self.cursor + 1).min(rows.saturating_sub(1));
                AskOutcome::Pending
            }
            KeyCode::Char('y') if self.current().kind == QuestionKind::YesNo => {
                self.answer("yes".into())
            }
            KeyCode::Char('n') if self.current().kind == QuestionKind::YesNo => {
                self.answer("no".into())
            }
            KeyCode::Char(' ') if self.current().kind == QuestionKind::Multi => {
                if let Some(c) = self.checked.get_mut(self.cursor) {
                    *c = !*c;
                }
                AskOutcome::Pending
            }
            KeyCode::Char(d @ '1'..='9') => {
                let n = d as usize - '1' as usize;
                if n < rows {
                    self.cursor = n;
                    if self.current().kind == QuestionKind::Single
                        || self.current().kind == QuestionKind::YesNo
                    {
                        return self.confirm();
                    }
                }
                AskOutcome::Pending
            }
            KeyCode::Enter => self.confirm(),
            _ => AskOutcome::Pending,
        }
    }

    fn checked_labels(&self) -> Vec<String> {
        let q = self.current();
        q.options
            .iter()
            .zip(&self.checked)
            .filter(|(_, c)| **c)
            .map(|(o, _)| o.label.clone())
            .collect()
    }

    fn confirm(&mut self) -> AskOutcome {
        let q = self.current().clone();
        match q.kind {
            QuestionKind::YesNo => self.answer(if self.cursor == 0 { "yes" } else { "no" }.into()),
            QuestionKind::Single => match q.options.get(self.cursor) {
                Some(o) => self.answer(o.label.clone()),
                None => {
                    self.typing = Some(String::new());
                    AskOutcome::Pending
                }
            },
            QuestionKind::Multi => {
                if self.cursor >= q.options.len() {
                    self.typing = Some(String::new());
                    return AskOutcome::Pending;
                }
                let labels = self.checked_labels();
                if labels.is_empty() {
                    // Enter on a highlighted row with nothing checked means "this one".
                    return self.answer(q.options[self.cursor].label.clone());
                }
                self.answer(labels.join(", "))
            }
            QuestionKind::Text => AskOutcome::Pending,
        }
    }
}

#[cfg(test)]
mod tests {
    use kotaro_tools::ask::Choice;
    use ratatui::crossterm::event::{KeyEventKind, KeyEventState};

    use super::*;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent {
            code,
            modifiers: KeyModifiers::NONE,
            kind: KeyEventKind::Press,
            state: KeyEventState::NONE,
        }
    }

    fn choice(label: &str, recommended: bool) -> Choice {
        Choice {
            label: label.into(),
            description: None,
            recommended,
        }
    }

    fn q(kind: QuestionKind, options: Vec<Choice>) -> Question {
        Question {
            prompt: "p".into(),
            kind,
            options,
        }
    }

    fn press(s: &mut AskState, codes: &[KeyCode]) -> AskOutcome {
        let mut out = AskOutcome::Pending;
        for c in codes {
            out = s.on_key(key(*c));
        }
        out
    }

    #[test]
    fn single_choice_starts_on_the_recommended_option() {
        let mut s = AskState::new(vec![q(
            QuestionKind::Single,
            vec![choice("a", false), choice("b", true)],
        )]);
        assert_eq!(s.cursor, 1);
        assert_eq!(
            press(&mut s, &[KeyCode::Enter]),
            AskOutcome::Done(vec!["b".into()])
        );
    }

    #[test]
    fn arrows_digits_and_other() {
        let opts = vec![choice("a", false), choice("b", false)];
        let mut s = AskState::new(vec![q(QuestionKind::Single, opts.clone())]);
        assert_eq!(
            press(&mut s, &[KeyCode::Down, KeyCode::Enter]),
            AskOutcome::Done(vec!["b".into()])
        );

        let mut s = AskState::new(vec![q(QuestionKind::Single, opts.clone())]);
        assert_eq!(
            press(&mut s, &[KeyCode::Char('1')]),
            AskOutcome::Done(vec!["a".into()])
        );

        // Down twice lands on "Other…", Enter opens a text field.
        let mut s = AskState::new(vec![q(QuestionKind::Single, opts)]);
        press(
            &mut s,
            &[KeyCode::Down, KeyCode::Down, KeyCode::Down, KeyCode::Enter],
        );
        assert!(s.typing.is_some());
        let out = press(
            &mut s,
            &[KeyCode::Char('h'), KeyCode::Char('i'), KeyCode::Enter],
        );
        assert_eq!(out, AskOutcome::Done(vec!["hi".into()]));
    }

    #[test]
    fn multi_choice_collects_checked_options_and_other_text() {
        let opts = vec![choice("a", true), choice("b", false), choice("c", false)];
        let mut s = AskState::new(vec![q(QuestionKind::Multi, opts.clone())]);
        let out = press(
            &mut s,
            &[
                KeyCode::Down,
                KeyCode::Down,
                KeyCode::Char(' '),
                KeyCode::Enter,
            ],
        );
        assert_eq!(out, AskOutcome::Done(vec!["a, c".into()]));

        let mut s = AskState::new(vec![q(QuestionKind::Multi, opts)]);
        press(
            &mut s,
            &[KeyCode::Down, KeyCode::Down, KeyCode::Down, KeyCode::Enter],
        );
        let out = press(&mut s, &[KeyCode::Char('x'), KeyCode::Enter]);
        assert_eq!(
            out,
            AskOutcome::Done(vec!["a, x".into()]),
            "recommended stays checked"
        );
    }

    #[test]
    fn yes_no_and_text_questions_in_a_batch() {
        let mut s = AskState::new(vec![
            q(QuestionKind::YesNo, vec![]),
            q(QuestionKind::Text, vec![]),
            q(QuestionKind::YesNo, vec![]),
        ]);
        assert_eq!(press(&mut s, &[KeyCode::Char('y')]), AskOutcome::Pending);
        assert_eq!(s.index, 1);
        assert!(s.typing.is_some(), "text questions start in typing mode");
        // Empty text is not accepted.
        assert_eq!(press(&mut s, &[KeyCode::Enter]), AskOutcome::Pending);
        press(
            &mut s,
            &[
                KeyCode::Char('o'),
                KeyCode::Char('k'),
                KeyCode::Backspace,
                KeyCode::Char('k'),
                KeyCode::Enter,
            ],
        );
        let out = press(&mut s, &[KeyCode::Down, KeyCode::Enter]);
        assert_eq!(
            out,
            AskOutcome::Done(vec!["yes".into(), "ok".into(), "no".into()])
        );
    }

    #[test]
    fn escape_cancels_and_ctrl_c_interrupts() {
        let mut s = AskState::new(vec![q(QuestionKind::Single, vec![choice("a", false)])]);
        assert_eq!(press(&mut s, &[KeyCode::Esc]), AskOutcome::Cancelled);
        let ctrl_c = KeyEvent {
            modifiers: KeyModifiers::CONTROL,
            ..key(KeyCode::Char('c'))
        };
        assert_eq!(s.on_key(ctrl_c), AskOutcome::Interrupt);
    }

    #[test]
    fn escape_in_other_field_returns_to_the_list() {
        let mut s = AskState::new(vec![q(QuestionKind::Single, vec![choice("a", false)])]);
        press(&mut s, &[KeyCode::Down, KeyCode::Enter]);
        assert!(s.typing.is_some());
        assert_eq!(press(&mut s, &[KeyCode::Esc]), AskOutcome::Pending);
        assert!(s.typing.is_none());
    }
}
