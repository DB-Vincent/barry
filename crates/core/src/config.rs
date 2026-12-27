//! Configuration loading.
//!
//! The file is deserialized into structs that reject unknown keys (#26). The
//! hand-rolled parser this replaced ignored anything it did not recognise, so a
//! misspelled `read_denny = [...]` left the credential paths unprotected with
//! no warning at all: the user believed they had configured a deny that never
//! existed.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use barry_policy::BashRule;
use barry_protocol::Decision;
use serde::Deserialize;
use thiserror::Error;

use crate::budget::Budgets;

/// Errors from config loading.
#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("config error in {path}: {source}")]
    Toml {
        path: String,
        source: toml::de::Error,
    },
    #[error("failed to read config file {path}: {source}")]
    Io {
        path: String,
        source: std::io::Error,
    },
    #[error("config error in {path}: {message}")]
    Invalid { path: String, message: String },
}

/// User configuration.
#[derive(Debug, Clone)]
pub struct Config {
    /// A name in `models`, or a model id for the server at `BARRY_BASE_URL`.
    pub default_model: String,
    /// Model profiles (`[models.<name>]`).
    pub models: BTreeMap<String, ModelConfig>,
    /// Replaces barry's own system prompt; AGENTS.md and skills still follow.
    pub system_prompt: Option<String>,
    /// Whether a headless run approves what would otherwise need a person.
    /// Deny rules, read-deny paths and the OS sandbox still apply.
    pub headless: HeadlessApprovals,
    pub max_turns: u64,
    /// Context window used for compaction heuristics (tokens).
    pub context_window: u64,
    /// Sandbox: whether bash commands may access the network.
    pub sandbox_network: bool,
    /// Sandbox: run bash without the OS sandbox at all (#30). Off by default.
    /// When on, the session log records it and every command still goes
    /// through the bash rules and approvals below.
    pub sandbox_unsandboxed: bool,
    /// Filesystem: paths whose contents must never be read (expanded `~`,
    /// canonicalised where they exist).
    pub fs_read_deny: Vec<String>,
    /// Filesystem: path components that always require approval (e.g. `.git`,
    /// `.barry`, `.env`).
    pub fs_protected: Vec<String>,
    /// Whether tool results are redacted before they are sent to the model
    /// (#17). Off by default, which keeps BC-5.3: the model receives the real
    /// tool output and only the session log is redacted. Turn it on when the
    /// provider is remote and tool output may carry credentials.
    pub redact_tool_output: bool,
    /// Bash rules (`[[rule]]`), applied after the built-in defaults.
    pub rules: Vec<BashRule>,
    /// Hooks run around tool execution (PLAN 6.5).
    pub hooks: Vec<HookConfig>,
    /// Limits for one autonomous run (`[budgets]`).
    pub budgets: Budgets,
}

/// What a headless run does with an action that needs approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadlessApprovals {
    Deny,
    Allow,
}

/// A model and where to reach it (`[models.<name>]`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModelConfig {
    /// The id sent to the provider.
    pub id: String,
    /// `None` means `BARRY_BASE_URL` or its default.
    pub base_url: Option<String>,
    /// The environment variable that holds the API key.
    pub api_key_env: Option<String>,
    pub context_window: u64,
    pub max_output_tokens: u64,
}

const DEFAULT_CONTEXT_WINDOW: u64 = 32_768;
const DEFAULT_MAX_OUTPUT_TOKENS: u64 = 8_192;
const DEFAULT_MAX_TURNS: u64 = 50;

/// Tokens of the context window kept free for the reply and for compaction. A
/// window that is not larger would be compacted before every request.
pub(crate) const CONTEXT_RESERVE: u64 = 16_384;

/// A single hook: `[[hooks.PreToolUse]]` in the config.
#[derive(Debug, Clone)]
pub struct HookConfig {
    /// Regex matched against the tool name (e.g. `bash|write`).
    pub matcher: String,
    /// Command + arguments to run.
    pub command: Vec<String>,
    /// Hook timeout in seconds.
    pub timeout_secs: u64,
    /// If true, a non-zero / timeout result blocks the tool; otherwise just
    /// a warning is emitted.
    pub fail_closed: bool,
}

/// Read-deny paths used when the config does not say otherwise (#10).
///
/// These are where credentials live, and a read result goes to the model, so
/// `cat ~/.ssh/id_rsa` must not be allowed just because `cat` is a safe
/// command. Entries are paths, not globs: a read is denied for anything under
/// one of them.
///
/// Setting `fs.read_deny = []` in the config file opts out entirely.
pub fn default_read_deny() -> Vec<String> {
    [
        "~/.ssh",
        "~/.aws",
        "~/.config/gcloud",
        "~/.config/anthropic",
        "~/.kube",
        "~/.docker",
        "~/.gnupg",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}

/// Protected path components used when the config does not say otherwise.
/// A write to one of these always asks (PLAN 6.1.1, #10).
pub fn default_protected() -> Vec<String> {
    [".git", ".barry", ".env"]
        .into_iter()
        .map(String::from)
        .collect()
}

impl Default for Config {
    fn default() -> Self {
        Self {
            default_model: "local".to_string(),
            models: BTreeMap::new(),
            system_prompt: None,
            headless: HeadlessApprovals::Deny,
            max_turns: DEFAULT_MAX_TURNS,
            context_window: DEFAULT_CONTEXT_WINDOW,
            // Deny by default: network access and reading credential
            // directories are opt-in, because the output goes to the model
            // and the model may be remote (#10).
            sandbox_network: false,
            sandbox_unsandboxed: false,
            fs_read_deny: default_read_deny(),
            fs_protected: default_protected(),
            redact_tool_output: false,
            rules: vec![],
            hooks: vec![],
            budgets: Budgets::default(),
        }
    }
}

/// Where the config file lives when `$BARRY_CONFIG` is unset (#27).
///
/// `$XDG_CONFIG_HOME/barry/config.toml`, falling back to
/// `~/.config/barry/config.toml` as the XDG spec says.
#[must_use]
pub fn default_config_path() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME").filter(|dir| !dir.is_empty()) {
        return Some(PathBuf::from(dir).join("barry/config.toml"));
    }
    std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".config/barry/config.toml"))
}

impl Config {
    /// The profile called `name`, or that model id with the defaults.
    #[must_use]
    pub fn model(&self, name: &str) -> ModelConfig {
        self.models
            .get(name)
            .cloned()
            .unwrap_or_else(|| ModelConfig {
                id: name.to_string(),
                base_url: None,
                api_key_env: None,
                context_window: DEFAULT_CONTEXT_WINDOW,
                max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            })
    }

    /// The environment variables that hold barry's own API keys. Commands the
    /// model runs do not get them.
    #[must_use]
    pub fn key_env_names(&self) -> Vec<String> {
        let mut names = vec!["OPENAI_API_KEY".to_string()];
        names.extend(self.models.values().filter_map(|m| m.api_key_env.clone()));
        names
    }

    /// Load the user config.
    ///
    /// `$BARRY_CONFIG` wins whenever it is set; otherwise the XDG path is
    /// tried (#27). `Ok(None)` means there is no config file, so the built-in
    /// defaults apply; a file that exists but does not parse is an error.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Io`] if the file cannot be read and
    /// [`ConfigError::Toml`] if it is not valid TOML.
    pub fn load() -> Result<Option<Self>, ConfigError> {
        match std::env::var("BARRY_CONFIG") {
            Ok(path) => Self::load_from(Path::new(&path)),
            Err(_) => match default_config_path() {
                Some(path) => Self::load_from(&path),
                None => Ok(None),
            },
        }
    }

    /// Load from an explicit path. A missing file is not an error.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::Io`] if the file cannot be read and
    /// [`ConfigError::Toml`] if it is not valid TOML.
    pub fn load_from(path: &Path) -> Result<Option<Self>, ConfigError> {
        if !path.exists() {
            return Ok(None);
        }

        let content = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
            path: path.display().to_string(),
            source,
        })?;

        let file: FileConfig = toml::from_str(&content).map_err(|source| ConfigError::Toml {
            path: path.display().to_string(),
            source,
        })?;

        let path_label = path.display().to_string();
        let invalid = |message: String| ConfigError::Invalid {
            path: path_label.clone(),
            message,
        };

        let mut rules = Vec::with_capacity(file.rule.len());
        for rule in file.rule {
            if rule.id.is_empty() || rule.pattern.is_empty() {
                return Err(invalid(format!(
                    "rule {}: both `id` and `match` must be non-empty",
                    rule.id
                )));
            }
            let decision = match rule.decision.as_str() {
                "allow" => Decision::Allow,
                "deny" => Decision::Deny {
                    reason: format!("rule {} denies this command", rule.id),
                },
                "ask" => Decision::Ask {
                    reason: format!("rule {} requires approval", rule.id),
                },
                other => {
                    return Err(invalid(format!(
                        "rule {}: unknown decision {other:?} (expected allow, ask or deny)",
                        rule.id
                    )));
                }
            };
            rules.push(BashRule {
                id: rule.id,
                r#match: rule.pattern,
                decision,
            });
        }

        // A hook the user wrote must not be dropped because half of it is
        // missing, for the same reason a malformed rule is an error.
        let mut hooks = Vec::with_capacity(file.hooks.pre_tool_use.len());
        for hook in file.hooks.pre_tool_use {
            if hook.matcher.is_empty() || hook.command.is_empty() {
                return Err(invalid(
                    "hooks.PreToolUse: `matcher` and `command` are both required".to_string(),
                ));
            }
            hooks.push(HookConfig {
                matcher: hook.matcher,
                command: hook.command,
                timeout_secs: hook.timeout_secs,
                fail_closed: hook.fail_closed,
            });
        }

        // A wrong type is a config error (see `BudgetsSection`), and so is a
        // cost limit without prices: an ignored limit protects nothing.
        let budgets = Budgets {
            max_total_tokens: file.budgets.max_total_tokens,
            max_cost_usd: file.budgets.max_cost_usd,
            max_wall_secs: file.budgets.max_wall_secs,
            max_bash_secs: file.budgets.max_bash_secs,
            price_input_per_mtok: file.budgets.price_input_per_mtok,
            price_output_per_mtok: file.budgets.price_output_per_mtok,
        };
        budgets.validate().map_err(invalid)?;

        let headless = match file.approvals.headless.as_deref() {
            None | Some("deny") => HeadlessApprovals::Deny,
            Some("allow") => HeadlessApprovals::Allow,
            Some(other) => {
                return Err(invalid(format!(
                    "approvals.headless: unknown value {other:?} (expected allow or deny)"
                )));
            }
        };
        let max_turns = file.max_turns.unwrap_or(DEFAULT_MAX_TURNS);
        if max_turns == 0 {
            return Err(invalid("max_turns must be above 0".to_string()));
        }
        if file
            .system_prompt
            .as_ref()
            .is_some_and(|prompt| prompt.trim().is_empty())
        {
            return Err(invalid(
                "system_prompt is empty; leave it out to use barry's own".to_string(),
            ));
        }
        let mut models = BTreeMap::new();
        for (name, section) in file.models {
            let model = section
                .check()
                .map_err(|message| invalid(format!("models.{name}: {message}")))?;
            models.insert(name, model);
        }

        Ok(Some(Self {
            default_model: file.default_model.unwrap_or_else(|| "local".to_string()),
            models,
            system_prompt: file.system_prompt,
            headless,
            max_turns,
            context_window: DEFAULT_CONTEXT_WINDOW,
            sandbox_network: file.sandbox.network,
            sandbox_unsandboxed: file.sandbox.unsandboxed,
            fs_read_deny: file.fs.read_deny.unwrap_or_else(default_read_deny),
            fs_protected: file.fs.protected.unwrap_or_else(default_protected),
            redact_tool_output: file.redaction.tool_output,
            rules,
            hooks,
            budgets,
        }))
    }
}

/// The config file as written.
///
/// `deny_unknown_fields` on every level is the point of #26: a key the loader
/// does not implement is an error, not a setting that quietly does nothing.
/// That includes the PLAN 6.8 keys that are still unimplemented, which is
/// deliberate - a config written for a future schema should fail loudly rather
/// than half-apply.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FileConfig {
    default_model: Option<String>,
    max_turns: Option<u64>,
    system_prompt: Option<String>,
    models: BTreeMap<String, ModelSection>,
    approvals: ApprovalsSection,
    sandbox: SandboxSection,
    fs: FsSection,
    redaction: RedactionSection,
    /// `[[rule]]` entries.
    #[serde(rename = "rule")]
    rule: Vec<RuleSection>,
    hooks: HooksSection,
    budgets: BudgetsSection,
}

/// `[models.<name>]`: see [`ModelConfig`].
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelSection {
    id: String,
    base_url: Option<String>,
    api_key_env: Option<String>,
    context_window: Option<u64>,
    max_output_tokens: Option<u64>,
}

impl ModelSection {
    fn check(self) -> Result<ModelConfig, String> {
        let model = ModelConfig {
            id: self.id,
            base_url: self.base_url,
            api_key_env: self.api_key_env,
            context_window: self.context_window.unwrap_or(DEFAULT_CONTEXT_WINDOW),
            max_output_tokens: self.max_output_tokens.unwrap_or(DEFAULT_MAX_OUTPUT_TOKENS),
        };
        if model.id.trim().is_empty() {
            return Err("id must not be empty".to_string());
        }
        if model.context_window <= CONTEXT_RESERVE {
            return Err(format!("context_window must be above {CONTEXT_RESERVE}"));
        }
        if model.max_output_tokens == 0 {
            return Err("max_output_tokens must be above 0".to_string());
        }
        Ok(model)
    }
}

/// `[approvals]`: see [`Config::headless`].
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct ApprovalsSection {
    headless: Option<String>,
}

/// `[budgets]`: see [`Budgets`].
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct BudgetsSection {
    max_total_tokens: Option<u64>,
    max_cost_usd: Option<f64>,
    max_wall_secs: Option<u64>,
    max_bash_secs: Option<u64>,
    price_input_per_mtok: Option<f64>,
    price_output_per_mtok: Option<f64>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct SandboxSection {
    network: bool,
    /// `sandbox.unsandboxed`: see [`Config::sandbox_unsandboxed`].
    unsandboxed: bool,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct FsSection {
    /// `None` means "not configured", so the credential defaults apply; `[]`
    /// means the user opted out of them.
    read_deny: Option<Vec<String>>,
    protected: Option<Vec<String>>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct RedactionSection {
    tool_output: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSection {
    id: String,
    #[serde(rename = "match")]
    pattern: String,
    decision: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
struct HooksSection {
    #[serde(rename = "PreToolUse")]
    pre_tool_use: Vec<HookSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HookSection {
    matcher: String,
    command: Vec<String>,
    #[serde(default = "default_hook_timeout")]
    timeout_secs: u64,
    #[serde(default)]
    fail_closed: bool,
}

fn default_hook_timeout() -> u64 {
    10
}
