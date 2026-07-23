//! TUI-private trusted decision parsing for one bound execution approval.
//!
//! These types never cross the app-server protocol boundary. Only the direct
//! interactive composer creates trusted decision events; app-server, replay,
//! queued, and automation inputs retain their existing untrusted behavior.

use codex_app_server_protocol::CommandExecutionApprovalDecision;

const TRUSTED_PLAN_SCRIPT: &str = "trusted-cross-host-plan.py";
const TRUSTED_PLAN_BINARY: &str = "trusted-cross-host-plan";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TrustedDecisionAction {
    Approve,
    Merge,
    Publish,
    Cancel,
}

impl TrustedDecisionAction {
    pub(crate) fn approval_decision(self) -> CommandExecutionApprovalDecision {
        match self {
            Self::Approve | Self::Merge | Self::Publish => CommandExecutionApprovalDecision::Accept,
            Self::Cancel => CommandExecutionApprovalDecision::Cancel,
        }
    }
}

pub(crate) fn parse_interactive_decision(text: &str) -> Option<TrustedDecisionAction> {
    // Reject transport/control characters before trimming. Otherwise a copied
    // multiline or replayed string such as "发布\\n" could normalize into a
    // one-word approval. The two Unicode line separators close the same gap
    // for pasted rich text.
    if text
        .chars()
        .any(|character| character.is_control() || matches!(character, '\u{2028}' | '\u{2029}'))
        || text.contains('`')
        || text.contains("http://")
        || text.contains("https://")
    {
        return None;
    }
    let normalized = text.trim().trim_end_matches(['吧', '。', '！', '!']);
    let normalized = normalized
        .strip_prefix("麻烦你")
        .or_else(|| normalized.strip_prefix("请你"))
        .or_else(|| normalized.strip_prefix("请"))
        .unwrap_or(normalized);
    let normalized = normalized.strip_prefix("帮我").unwrap_or(normalized);
    match normalized {
        "审批通过" | "审批通过当前改动" | "允许执行当前操作" => {
            Some(TrustedDecisionAction::Approve)
        }
        "合并" | "合并当前改动" | "合并当前PR" => Some(TrustedDecisionAction::Merge),
        "发布" | "上线" | "部署" | "发布当前版本" | "上线当前版本" => {
            Some(TrustedDecisionAction::Publish)
        }
        "取消" | "取消当前操作" | "撤销刚才的授权" => {
            Some(TrustedDecisionAction::Cancel)
        }
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct TrustedPlanBinding {
    pub(super) proposal_id: String,
    pub(super) plan_id: String,
    pub(super) plan_digest: String,
    pub(super) action: TrustedDecisionAction,
    pub(super) summary: String,
}

impl TrustedPlanBinding {
    pub(super) fn from_command(command: &str) -> Option<Self> {
        let parts = shlex::split(command)?;
        // A trusted plan command must be a direct argv with no shell-active
        // characters. The pending exec is reconstructed and run through a shell
        // downstream, so a `bash -lc` wrapper or a `$()` / backtick / `;` / `|`
        // inside any token would let shell expansion diverge from what was
        // validated here and shown to the user. Fail closed rather than approve
        // an exec whose real effect we cannot vouch for.
        if parts.iter().any(|part| contains_shell_metachar(part)) {
            return None;
        }

        let args = trusted_plan_args(&parts)?;
        validate_flag_pairs(args)?;
        let proposal_id = required_flag(args, "--proposal-id")?;
        let plan_id = required_flag(args, "--plan-id")?;
        let plan_digest = required_flag(args, "--plan-digest")?;
        let action = match required_flag(args, "--action")?.as_str() {
            "approve" => TrustedDecisionAction::Approve,
            "merge" => TrustedDecisionAction::Merge,
            "publish" => TrustedDecisionAction::Publish,
            "cancel" => TrustedDecisionAction::Cancel,
            _ => return None,
        };
        let summary = required_flag(args, "--summary")?;

        if proposal_id.is_empty()
            || proposal_id.len() > 128
            || plan_id.is_empty()
            || plan_id.len() > 128
            || summary.is_empty()
            || summary.len() > 240
            || plan_digest.len() != 64
            || !plan_digest.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return None;
        }

        Some(Self {
            proposal_id,
            plan_id,
            plan_digest: plan_digest.to_ascii_lowercase(),
            action,
            summary,
        })
    }
}

fn trusted_plan_args(parts: &[String]) -> Option<&[String]> {
    // The executor (or the script it runs) must be referenced by an absolute
    // path, never a bare name resolved through $PATH. When the operator pins the
    // canonical install path (CODEX_TRUSTED_PLAN_PATH, set to the promoted
    // executor location from the paired manifest), the approved command must
    // reference exactly that path -- closing the same-basename-elsewhere disguise.
    let pinned = std::env::var("CODEX_TRUSTED_PLAN_PATH").ok();
    match parts {
        [executable, subcommand, args @ ..]
            if executable_is_authorized(executable, pinned.as_deref())
                && matches!(
                    executable_name(executable),
                    Some(TRUSTED_PLAN_SCRIPT | TRUSTED_PLAN_BINARY)
                )
                && subcommand == "execute" =>
        {
            Some(args)
        }
        [python, script, subcommand, args @ ..]
            if matches!(executable_name(python), Some("python" | "python3"))
                && executable_is_authorized(script, pinned.as_deref())
                && executable_name(script) == Some(TRUSTED_PLAN_SCRIPT)
                && subcommand == "execute" =>
        {
            Some(args)
        }
        _ => None,
    }
}

/// A trusted plan executable must be an absolute path, and -- when a canonical
/// install path is pinned -- exactly that path. Absent a pin, absolute is the
/// floor. Pure (path string only) so the trust rule stays unit testable.
fn executable_is_authorized(path: &str, pinned: Option<&str>) -> bool {
    if !is_absolute_path(path) {
        return false;
    }
    match pinned {
        Some(expected) if !expected.is_empty() => path == expected,
        _ => true,
    }
}

fn validate_flag_pairs(args: &[String]) -> Option<()> {
    if !args.len().is_multiple_of(2) {
        return None;
    }
    for pair in args.chunks_exact(2) {
        if !matches!(
            pair[0].as_str(),
            "--proposal-id"
                | "--plan-id"
                | "--plan-digest"
                | "--action"
                | "--summary"
                | "--plan-file"
                | "--ledger-dir"
        ) || pair[1].starts_with("--")
        {
            return None;
        }
    }
    Some(())
}

fn executable_name(value: &str) -> Option<&str> {
    std::path::Path::new(value).file_name()?.to_str()
}

fn contains_shell_metachar(value: &str) -> bool {
    // Characters a POSIX shell treats as active. Trusted plan commands are argv
    // only; any of these in a token means shell reconstruction could diverge
    // from what was validated, so the binding is refused.
    value.chars().any(|c| {
        matches!(
            c,
            '$' | '`'
                | ';'
                | '|'
                | '&'
                | '<'
                | '>'
                | '('
                | ')'
                | '{'
                | '}'
                | '['
                | ']'
                | '*'
                | '?'
                | '~'
                | '\\'
                | '\n'
                | '\r'
        )
    })
}

fn is_absolute_path(value: &str) -> bool {
    std::path::Path::new(value).is_absolute()
}

fn required_flag(args: &[String], name: &str) -> Option<String> {
    let mut matches = args.windows(2).filter(|pair| pair[0] == name);
    let value = matches.next()?.get(1)?.clone();
    if matches.next().is_some() || value.starts_with("--") {
        return None;
    }
    Some(value)
}

#[cfg(test)]
#[path = "trusted_decision_tests.rs"]
mod tests;
