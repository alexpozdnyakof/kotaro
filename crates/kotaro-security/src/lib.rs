//! Security layer: command classes, permissions, scope-guard, journal and secret redaction.

mod class;
mod config;
mod injection;
mod journal;
mod policy;
mod redact;
mod scope;
pub mod shell;

pub use class::Class;
pub use config::{ConfigError, load_policy, read_yaml};
pub use injection::{InjectionScanner, wrap_untrusted};
pub use journal::{
    Entry as JournalEntry, Journal, JournalError, Record as JournalRecord, verify as verify_journal,
};
pub use policy::{Assessment, Decision, Mode, PermissionsFile, Policy};
pub use redact::Redactor;
pub use scope::{Scope, Verdict};
