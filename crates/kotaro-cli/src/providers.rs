//! Provider profiles and the privacy gate for cloud models.
//!
//! Profiles live in `providers.yaml` (global under project). Cloud models are denied by
//! default: they start only when the *project* file says `cloud: allow`. A global file cannot
//! grant it, so a stray key in the environment never sends another project's data out.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use async_trait::async_trait;
use kotaro_llm::{ChatRequest, EventStream, LlmError, LlmProvider};
use kotaro_security::{ConfigError, Redactor, read_yaml};
use serde::Deserialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Trust {
    Local,
    Cloud,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CloudSetting {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub base_url: String,
    pub model: String,
    pub trust: Trust,
    /// Name of the environment variable that holds the key. The key itself is never stored.
    #[serde(default)]
    pub api_key_env: Option<String>,
    /// Context window in tokens.
    #[serde(default)]
    pub window: Option<u64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProvidersFile {
    #[serde(default)]
    pub cloud: Option<CloudSetting>,
    #[serde(default)]
    pub main: Option<String>,
    #[serde(default)]
    pub aux: Option<String>,
    /// Profile the sub-agents run on (default: the main one). The model cannot choose it.
    #[serde(default)]
    pub subagent: Option<String>,
    #[serde(default)]
    pub profiles: BTreeMap<String, Profile>,
}

/// A profile ready to build a client from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resolved {
    pub name: String,
    pub base_url: String,
    pub model: String,
    pub api_key: Option<String>,
    pub trust: Trust,
    pub window: Option<u64>,
}

impl Resolved {
    pub fn is_cloud(&self) -> bool {
        self.trust == Trust::Cloud
    }

    /// Shown in the status line.
    pub fn label(&self) -> String {
        let mark = if self.is_cloud() { "☁ " } else { "" };
        format!("{mark}{}/{}", self.name, self.model)
    }
}

/// What the command line asked for.
#[derive(Debug, Default, Clone)]
pub struct Request {
    pub profile: Option<String>,
    pub aux_profile: Option<String>,
    pub model: Option<String>,
    pub aux_model: Option<String>,
    pub base_url: Option<String>,
    pub api_key: Option<String>,
    pub allow_cloud_aux: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Plan {
    pub main: Resolved,
    pub aux: Option<Resolved>,
    pub sub: Option<Resolved>,
}

/// Loads `providers.yaml` from both layers. `cloud:` is only honoured in the project file.
pub fn load(global: Option<&Path>, project: Option<&Path>) -> Result<ProvidersFile, ConfigError> {
    let mut merged = ProvidersFile::default();
    if let Some(dir) = global
        && let Some(layer) = read_yaml::<ProvidersFile>(&dir.join("providers.yaml"))?
    {
        if layer.cloud.is_some() {
            return Err(ConfigError::Invalid {
                path: dir.join("providers.yaml"),
                message: "`cloud:` is only honoured in the project's .kotaro/providers.yaml; \
                          remove it here"
                    .into(),
            });
        }
        merged = layer;
    }
    if let Some(dir) = project
        && let Some(layer) = read_yaml::<ProvidersFile>(&dir.join("providers.yaml"))?
    {
        merged.cloud = layer.cloud;
        merged.main = layer.main.or(merged.main);
        merged.aux = layer.aux.or(merged.aux);
        merged.subagent = layer.subagent.or(merged.subagent);
        merged.profiles.extend(layer.profiles);
    }
    Ok(merged)
}

/// True for addresses that stay on this machine or the local network.
pub fn host_is_local(base_url: &str) -> bool {
    let Some(rest) = base_url.split("://").nth(1) else {
        return false;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let authority = authority.rsplit('@').next().unwrap_or("");
    let host = if let Some(v6) = authority.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        authority.split(':').next().unwrap_or("")
    };
    let host = host.to_ascii_lowercase();
    if host == "localhost" || host == "host.docker.internal" || host.ends_with(".local") {
        return true;
    }
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        Ok(IpAddr::V6(ip)) => {
            ip.is_loopback() || (ip.segments()[0] & 0xfe00) == 0xfc00 // unique local
        }
        Err(_) => false,
    }
}

fn from_profile(
    name: &str,
    p: &Profile,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Resolved, String> {
    if p.trust == Trust::Local && !host_is_local(&p.base_url) {
        return Err(format!(
            "profile `{name}` is marked `trust: local`, but {} is not a local address; \
             set `trust: cloud` if the data really leaves this network",
            p.base_url
        ));
    }
    let api_key =
        match &p.api_key_env {
            Some(var) => Some(env(var).filter(|v| !v.is_empty()).ok_or_else(|| {
                format!("profile `{name}`: environment variable {var} is not set")
            })?),
            None => None,
        };
    Ok(Resolved {
        name: name.to_string(),
        base_url: p.base_url.clone(),
        model: p.model.clone(),
        api_key,
        trust: p.trust,
        window: p.window,
    })
}

fn lookup(
    file: &ProvidersFile,
    name: &str,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Resolved, String> {
    let profile = file.profiles.get(name).ok_or_else(|| {
        let known: Vec<&str> = file.profiles.keys().map(String::as_str).collect();
        format!("unknown profile `{name}` (known: {})", known.join(", "))
    })?;
    from_profile(name, profile, env)
}

/// A profile made of the plain command-line flags. Its trust follows the address, so
/// `--base-url https://api.x.ai/v1` is a cloud profile and hits the same gate.
fn ad_hoc(req: &Request, model: String) -> Resolved {
    let base_url = req
        .base_url
        .clone()
        .unwrap_or_else(|| "http://127.0.0.1:11434/v1".into());
    let trust = if host_is_local(&base_url) {
        Trust::Local
    } else {
        Trust::Cloud
    };
    Resolved {
        name: "cli".into(),
        base_url,
        model,
        api_key: req.api_key.clone(),
        trust,
        window: None,
    }
}

/// Picks the main and Aux profiles and applies the privacy rules.
pub fn resolve(
    file: &ProvidersFile,
    req: &Request,
    env: &dyn Fn(&str) -> Option<String>,
) -> Result<Plan, String> {
    let mut main = if let Some(name) = &req.profile {
        lookup(file, name, env)?
    } else if let Some(model) = &req.model {
        ad_hoc(req, model.clone())
    } else if let Some(name) = &file.main {
        lookup(file, name, env)?
    } else {
        return Err(
            "no model: pass --model, or --profile, or set `main:` in providers.yaml".into(),
        );
    };
    if req.profile.is_some()
        && let Some(model) = &req.model
    {
        main.model = model.clone();
    }
    if let Some(key) = &req.api_key
        && main.api_key.is_none()
    {
        main.api_key = Some(key.clone());
    }

    let aux = if let Some(name) = &req.aux_profile {
        Some(lookup(file, name, env)?)
    } else if let Some(model) = &req.aux_model {
        // Same endpoint as the main model, so it inherits its trust level.
        let mut aux = main.clone();
        aux.model = model.clone();
        Some(aux)
    } else if let Some(name) = &file.aux {
        Some(lookup(file, name, env)?)
    } else {
        None
    };

    let cloud_allowed = file.cloud == Some(CloudSetting::Allow);
    if main.is_cloud() && !cloud_allowed {
        return Err(refusal(&main));
    }
    if let Some(aux) = &aux
        && aux.is_cloud()
    {
        if !cloud_allowed {
            return Err(refusal(aux));
        }
        if !req.allow_cloud_aux {
            return Err(format!(
                "the Aux model `{}` is a cloud model. Aux sees raw tool output (for summaries and \
                 injection checks), so it must be local unless you pass --allow-cloud-aux",
                aux.label()
            ));
        }
    }
    // Sub-agents see raw tool output just like the main model, so the same opt-in applies.
    let sub = file
        .subagent
        .as_ref()
        .map(|name| lookup(file, name, env))
        .transpose()?;
    if let Some(sub) = &sub
        && sub.is_cloud()
        && !cloud_allowed
    {
        return Err(refusal(sub));
    }
    Ok(Plan { main, aux, sub })
}

fn refusal(p: &Resolved) -> String {
    format!(
        "`{}` is a cloud model, and cloud models are off for this project. Tool output and \
         findings would leave this machine. To allow it, add `cloud: allow` to \
         .kotaro/providers.yaml in this project (a global file cannot enable it)",
        p.label()
    )
}

/// Redacts secrets from everything that is sent to a cloud model. The local history is not
/// touched; only the outgoing copy is.
pub struct RedactingProvider {
    inner: Arc<dyn LlmProvider>,
    redactor: Redactor,
}

impl RedactingProvider {
    pub fn new(inner: Arc<dyn LlmProvider>, secrets: Vec<String>) -> Self {
        Self {
            inner,
            redactor: Redactor::new(secrets),
        }
    }
}

#[async_trait]
impl LlmProvider for RedactingProvider {
    async fn stream_chat(&self, mut req: ChatRequest) -> Result<EventStream, LlmError> {
        for m in &mut req.messages {
            m.content = self.redactor.redact(&m.content);
            for call in &mut m.tool_calls {
                call.arguments = self.redactor.redact(&call.arguments);
            }
        }
        self.inner.stream_chat(req).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use kotaro_llm::{Completion, Message, ReplayProvider};
    use std::fs;

    fn no_env(_: &str) -> Option<String> {
        None
    }

    fn file(yaml: &str) -> ProvidersFile {
        serde_yaml_ng::from_str(yaml).unwrap()
    }

    const YAML: &str = "
profiles:
  qwen: {base_url: 'http://127.0.0.1:11434/v1', model: q, trust: local, window: 65536}
  small: {base_url: 'http://localhost:8080/v1', model: s, trust: local}
  xai: {base_url: 'https://api.x.ai/v1', model: grok, trust: cloud, api_key_env: XAI_KEY}
main: qwen
aux: small
";

    fn env(name: &str) -> Option<String> {
        (name == "XAI_KEY").then(|| "xai-secret-value".to_string())
    }

    #[test]
    fn local_profiles_resolve_without_any_opt_in() {
        let plan = resolve(&file(YAML), &Request::default(), &no_env).unwrap();
        assert_eq!(plan.main.name, "qwen");
        assert_eq!(plan.main.window, Some(65536));
        assert_eq!(plan.aux.unwrap().name, "small");
        assert!(plan.sub.is_none());
    }

    #[test]
    fn a_cloud_subagent_profile_needs_the_project_opt_in() {
        let with_sub = format!("subagent: xai\n{YAML}");
        let err = resolve(&file(&with_sub), &Request::default(), &env).unwrap_err();
        assert!(err.contains("cloud: allow"), "{err}");
        let allowed = file(&format!("cloud: allow\n{with_sub}"));
        let plan = resolve(&allowed, &Request::default(), &env).unwrap();
        assert_eq!(plan.sub.unwrap().name, "xai");
        assert_eq!(plan.main.name, "qwen");
    }

    #[test]
    fn cloud_is_refused_until_the_project_allows_it() {
        let req = Request {
            profile: Some("xai".into()),
            ..Default::default()
        };
        let err = resolve(&file(YAML), &req, &env).unwrap_err();
        assert!(err.contains("cloud: allow"), "{err}");

        let allowed = file(&format!("cloud: allow\n{YAML}"));
        let plan = resolve(&allowed, &req, &env).unwrap();
        assert!(plan.main.is_cloud());
        assert_eq!(plan.main.api_key.as_deref(), Some("xai-secret-value"));
        assert!(plan.main.label().starts_with('☁'));

        let denied = file(&format!("cloud: deny\n{YAML}"));
        assert!(resolve(&denied, &req, &env).is_err());
    }

    #[test]
    fn a_cloud_aux_needs_its_own_flag() {
        let allowed = file(&format!("cloud: allow\n{YAML}"));
        let mut req = Request {
            aux_profile: Some("xai".into()),
            ..Default::default()
        };
        let err = resolve(&allowed, &req, &env).unwrap_err();
        assert!(err.contains("--allow-cloud-aux"), "{err}");
        req.allow_cloud_aux = true;
        assert!(
            resolve(&allowed, &req, &env)
                .unwrap()
                .aux
                .unwrap()
                .is_cloud()
        );
        // The flag alone is not enough without the project opt-in.
        assert!(resolve(&file(YAML), &req, &env).is_err());
    }

    #[test]
    fn plain_flags_pointing_at_a_remote_host_are_cloud() {
        let req = Request {
            model: Some("grok".into()),
            base_url: Some("https://api.x.ai/v1".into()),
            api_key: Some("k".into()),
            ..Default::default()
        };
        assert!(resolve(&ProvidersFile::default(), &req, &no_env).is_err());
        let local = Request {
            model: Some("m".into()),
            ..Default::default()
        };
        let plan = resolve(&ProvidersFile::default(), &local, &no_env).unwrap();
        assert_eq!(plan.main.trust, Trust::Local);
        assert_eq!(plan.main.model, "m");
    }

    #[test]
    fn aux_model_flag_inherits_the_main_trust() {
        let req = Request {
            model: Some("grok".into()),
            aux_model: Some("grok-mini".into()),
            base_url: Some("https://api.x.ai/v1".into()),
            ..Default::default()
        };
        let allowed = file("cloud: allow");
        let err = resolve(&allowed, &req, &no_env).unwrap_err();
        assert!(err.contains("--allow-cloud-aux"), "{err}");
    }

    #[test]
    fn a_local_label_on_a_public_host_is_rejected() {
        let f = file(
            "profiles:\n  x: {base_url: 'https://api.x.ai/v1', model: m, trust: local}\nmain: x\n",
        );
        let err = resolve(&f, &Request::default(), &no_env).unwrap_err();
        assert!(err.contains("not a local address"), "{err}");
    }

    #[test]
    fn missing_key_variable_and_unknown_profile_are_reported() {
        let allowed = file(&format!("cloud: allow\n{YAML}"));
        let req = Request {
            profile: Some("xai".into()),
            ..Default::default()
        };
        let err = resolve(&allowed, &req, &no_env).unwrap_err();
        assert!(err.contains("XAI_KEY"), "{err}");
        let req = Request {
            profile: Some("nope".into()),
            ..Default::default()
        };
        assert!(
            resolve(&allowed, &req, &env)
                .unwrap_err()
                .contains("unknown profile")
        );
    }

    #[test]
    fn model_flag_overrides_the_profile_model() {
        let req = Request {
            profile: Some("qwen".into()),
            model: Some("other".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve(&file(YAML), &req, &no_env).unwrap().main.model,
            "other"
        );
    }

    #[test]
    fn host_detection() {
        for local in [
            "http://127.0.0.1:1/v1",
            "http://localhost/v1",
            "http://[::1]:8080/v1",
            "http://192.168.1.5:8000/v1",
            "http://10.0.0.2/v1",
            "http://gpu-box.local:1234/v1",
            "http://host.docker.internal:11434/v1",
        ] {
            assert!(host_is_local(local), "{local}");
        }
        for remote in [
            "https://api.x.ai/v1",
            "https://integrate.api.nvidia.com/v1",
            "http://8.8.8.8/v1",
            "http://localhost.evil.com/v1",
            "http://user@evil.com:80/v1",
            "not a url",
        ] {
            assert!(!host_is_local(remote), "{remote}");
        }
    }

    #[test]
    fn global_file_cannot_enable_cloud() {
        let global = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        fs::write(global.path().join("providers.yaml"), "cloud: allow\n").unwrap();
        let err = load(Some(global.path()), Some(project.path())).unwrap_err();
        assert!(
            err.to_string().contains("only honoured in the project"),
            "{err}"
        );
    }

    #[test]
    fn project_layer_overrides_global_profiles_and_grants_cloud() {
        let global = tempfile::tempdir().unwrap();
        let project = tempfile::tempdir().unwrap();
        fs::write(
            global.path().join("providers.yaml"),
            "main: a\nprofiles:\n  a: {base_url: 'http://127.0.0.1:1/v1', model: g, trust: local}\n",
        )
        .unwrap();
        fs::write(
            project.path().join("providers.yaml"),
            "cloud: allow\nmain: b\nprofiles:\n  b: {base_url: 'http://127.0.0.1:2/v1', model: p, trust: local}\n",
        )
        .unwrap();
        let f = load(Some(global.path()), Some(project.path())).unwrap();
        assert_eq!(f.cloud, Some(CloudSetting::Allow));
        assert_eq!(f.main.as_deref(), Some("b"));
        assert_eq!(f.profiles.len(), 2);
    }

    #[test]
    fn unknown_keys_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("providers.yaml"), "cloude: allow\n").unwrap();
        assert!(load(None, Some(dir.path())).is_err());
    }

    #[tokio::test]
    async fn outgoing_messages_are_redacted_but_the_history_is_not() {
        use futures::StreamExt;
        let replay = Arc::new(ReplayProvider::new([Completion::default()]));
        let provider = RedactingProvider::new(replay.clone(), vec!["xai-secret-value".into()]);
        let key = "0x4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
        let history = vec![Message::user(format!(
            "private key {key} and xai-secret-value"
        ))];
        let req = ChatRequest {
            messages: history.clone(),
            tools: vec![],
            temperature: None,
        };
        let mut stream = provider.stream_chat(req).await.unwrap();
        while stream.next().await.is_some() {}
        let sent = &replay.requests()[0].messages[0].content;
        assert!(
            !sent.contains("4c0883") && !sent.contains("xai-secret-value"),
            "{sent}"
        );
        assert!(history[0].content.contains("4c0883"));
    }
}
