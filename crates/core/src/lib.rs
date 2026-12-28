//! Core agent loop for barry.

use barry_protocol::{ApprovalChoice, ApprovalRequest, DecidedBy};

mod agent;
pub mod approval_file;
pub(crate) mod bounded;
pub mod budget;
pub mod config;
mod context;
mod hooks;
mod prompt;
mod redact;
pub mod session;
mod tools;
pub use agent::{Agent, RunStats};

/// Internals re-exported for this crate's integration tests only. Not part of
/// the supported API and may change without notice.
#[doc(hidden)]
pub mod testing {
    pub use crate::context::{instructions_section, skills_section};
    pub use crate::prompt::today;
    pub use crate::redact::Redactor;
}

/// Keep other processes of this user out of barry's memory and environment.
///
/// A command without the OS sandbox runs as the same user, so it could read
/// the API key from `/proc/<barry>/environ` (Linux) or through
/// `sysctl(KERN_PROCARGS2)` / `ps eww` (macOS) even when its own environment
/// does not have it. Programs barry starts are not affected.
///
/// `key_env_names` are the variables that hold barry's own API keys.
///
/// # Errors
///
/// Returns the error of the system call. Only Linux can fail.
pub fn protect_process(key_env_names: &[String]) -> std::io::Result<()> {
    #[cfg(target_os = "linux")]
    {
        let _ = key_env_names;
        rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable)?;
    }
    #[cfg(target_os = "macos")]
    for name in key_env_names {
        scrub_env(name);
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = key_env_names;
    Ok(())
}

/// macOS keeps a process's initial environment on its stack, and
/// `KERN_PROCARGS2` (what `ps eww` calls) reads that region. `unsetenv` alone
/// only drops the pointer from `environ`, so the original bytes stay
/// readable. Replace the entry with a fresh heap copy for barry's own lookups
/// and wipe the stack copy.
#[cfg(target_os = "macos")]
#[allow(
    unsafe_code,
    reason = "reading environ and wiping the initial environment needs raw pointers"
)]
fn scrub_env(name: &str) {
    use std::ffi::CStr;

    let Some(value) = std::env::var_os(name) else {
        return;
    };
    let prefix = format!("{name}=");

    // SAFETY: called once during startup before any task reads or writes the
    // environment; `_NSGetEnviron` returns this process's own environ array.
    let stack_entry = unsafe {
        let envp = *libc::_NSGetEnviron();
        let mut i = 0_usize;
        loop {
            let candidate = *envp.add(i);
            if candidate.is_null() {
                break std::ptr::null_mut();
            }
            if CStr::from_ptr(candidate)
                .to_bytes()
                .starts_with(prefix.as_bytes())
            {
                break candidate;
            }
            i += 1;
        }
    };

    // SAFETY: still startup, and no other thread reads or writes the
    // environment. `len` is read while the original string is intact; after
    // `remove_var` and `set_var`, `environ` points at the new heap copy, so
    // wiping the old bytes hides the key from `ps eww` without breaking
    // `std::env::var` for the provider.
    unsafe {
        let len = if stack_entry.is_null() {
            0
        } else {
            CStr::from_ptr(stack_entry).to_bytes().len()
        };
        std::env::remove_var(name);
        std::env::set_var(name, value.as_os_str());
        if !stack_entry.is_null() {
            std::ptr::write_bytes(stack_entry.cast::<u8>(), 0, len);
        }
    }
}

/// A boxed future, as returned by [`Approver::decide`].
pub use futures::future::BoxFuture;

/// Errors from the core agent.
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// A configuration value that cannot be used.
    #[error("config error: {0}")]
    Config(String),
    /// A hook matcher is not a valid regular expression.
    #[error("invalid hook matcher {matcher:?}: {source}")]
    HookMatcher {
        matcher: String,
        #[source]
        source: regex::Error,
    },
    /// The hook input could not be serialised to JSON.
    #[error("failed to serialize hook input: {0}")]
    HookInput(#[source] serde_json::Error),
    /// The LLM provider failed.
    #[error("provider error: {0}")]
    Llm(#[from] barry_llm::LlmError),
    /// The provider failed in a way that has no typed cause.
    #[error("provider error: {0}")]
    Provider(String),
    /// The OS sandbox could not be set up.
    #[error("sandbox error: {0}")]
    Sandbox(#[from] barry_sandbox::SandboxError),
    /// A directory grant was rejected by the policy.
    #[error("failed to grant directory: {0}")]
    Policy(#[from] barry_policy::PolicyError),
    /// A filesystem or process failure (#29). Kept apart from `Provider` so a
    /// missing file is not reported as an LLM failure.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("not implemented: {0}")]
    NotImplemented(String),
    /// The session log failed.
    #[error("session error: {0}")]
    Session(#[from] session::SessionError),
    /// The session log to resume fails hash-chain verification.
    #[error("session error: session log is broken at line {line}")]
    SessionBroken { line: usize },
    #[error("event channel closed")]
    ChannelClosed,
}

/// An approval decision callback.
pub trait Approver: Send + Sync {
    fn decide(&self, req: &ApprovalRequest) -> BoxFuture<'_, ApprovalChoice>;

    /// Like [`Approver::decide`], and says who decided, for the audit log.
    /// The default attributes the decision to the user. An approver driven by
    /// rules overrides this so the log shows the rule, and so the agent does
    /// not turn a one-off approval into a wider session grant.
    fn decide_attributed(
        &self,
        req: &ApprovalRequest,
    ) -> BoxFuture<'_, (ApprovalChoice, DecidedBy)> {
        let decision = self.decide(req);
        Box::pin(async move { (decision.await, DecidedBy::User) })
    }
}
