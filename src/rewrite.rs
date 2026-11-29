//! `piikill rewrite` — turns an arbitrary shell command into a scrubbed
//! equivalent: `piikill exec -- <command>` (or `piikill exec -- bash -c
//! '<command>'` for compound commands and shell builtins).
//!
//! The same engine powers two entry points:
//! - argv mode (`piikill rewrite git log -p`): prints the rewritten command;
//! - hook mode (a Claude Code `PreToolUse` JSON payload piped to stdin):
//!   emits the hook response with `updatedInput.command` rewritten.
//!
//! Standalone commands pass through unchanged when the command is allowlisted
//! (`[rewrite].skip_commands`), a `[rewrite].skip_patterns` regex matches,
//! `piikill` itself is being invoked, or `PIIKILL_RAW=1` is set.

use serde_json::{Value, json};

use crate::config::Config;

/// What `rewrite` decided to do with a command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decision {
    /// Print/submit this rewritten command instead of the original.
    Wrap(String),
    /// Leave the command untouched.
    Keep,
}

/// Words that cannot be executed as child processes (shell builtins) or
/// that would have no effect in a child shell.
const BUILTINS: &[&str] = &[
    "alias", "bg", "bind", "builtin", "caller", "command", "compgen", "complete", "declare",
    "dirs", "disown", "enable", "eval", "exec", "exit", "export", "fc", "fg", "getopts",
    "hash", "help", "history", "jobs", "let", "local", "logout", "mapfile", "popd", "pushd",
    "read", "readarray", "readonly", "return", "set", "shift", "shopt", "source", "suspend",
    "times", "trap", "type", "typeset", "ulimit", "umask", "unalias", "unset", "wait",
];

/// Characters that make a command a compound shell expression that must run
/// under `bash -c` (pipes, redirection, expansion, globs, quoting, ...).
const METACHARS: &str = "|&;()<>$`\\\"'\n*?[]{}#~!";

fn is_compound(command: &str) -> bool {
    command.chars().any(|c| METACHARS.contains(c))
}

/// Returns whether a command contains a top-level shell control operator.
/// Quotes, expansions, and grouped subshell expressions don't by themselves
/// make a command chain, so allowlisted standalone commands can stay in the
/// caller's shell even when their arguments need shell syntax.
fn has_command_chain(command: &str) -> bool {
    let chars = command.chars().collect::<Vec<_>>();
    let mut quote = None;
    let mut escaped = false;
    let mut paren_depth = 0usize;

    for (i, &c) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
                continue;
            }
            Some('"') => {
                if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    quote = None;
                }
                continue;
            }
            _ => {}
        }

        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            continue;
        }
        match c {
            '(' => paren_depth += 1,
            ')' => paren_depth = paren_depth.saturating_sub(1),
            ';' | '|' | '\n' | '\r' if paren_depth == 0 => return true,
            '&' if paren_depth == 0 => {
                let previous = i.checked_sub(1).and_then(|index| chars.get(index));
                let next = chars.get(i + 1);
                if previous != Some(&'>') && next != Some(&'>') {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

/// Detects shell constructs that execute another command. Command
/// substitutions remain active inside double quotes, while process
/// substitutions are recognized only outside quotes.
fn has_command_substitution(command: &str) -> bool {
    let chars = command.chars().collect::<Vec<_>>();
    let mut quote = None;
    let mut escaped = false;

    for (i, &c) in chars.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some('\'') => {
                if c == '\'' {
                    quote = None;
                }
                continue;
            }
            Some('"') => {
                if c == '\\' {
                    escaped = true;
                } else if c == '"' {
                    quote = None;
                } else if c == '`' || (c == '$' && chars.get(i + 1) == Some(&'(')) {
                    return true;
                }
                continue;
            }
            _ => {}
        }

        if c == '\\' {
            escaped = true;
            continue;
        }
        if c == '\'' || c == '"' {
            quote = Some(c);
            continue;
        }
        if c == '`' || ((c == '$' || c == '<' || c == '>') && chars.get(i + 1) == Some(&'(')) {
            return true;
        }
    }
    false
}

fn is_builtin(program: &str) -> bool {
    BUILTINS.contains(&program)
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    !name.is_empty()
        && name
            .chars()
            .enumerate()
            .all(|(i, c)| c == '_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()))
}

/// Quotes `s` for safe reuse in a POSIX shell word.
pub fn shell_quote(s: &str) -> String {
    if s.is_empty() {
        return "''".to_string();
    }
    let safe = s.chars().all(|c| {
        c.is_ascii_alphanumeric()
            || matches!(c, '_' | '-' | '.' | '/' | ':' | '=' | '@' | '%' | '+' | ',')
    });
    if safe {
        s.to_string()
    } else {
        format!("'{}'", s.replace('\'', "'\\''"))
    }
}

fn raw_mode_enabled() -> bool {
    matches!(
        std::env::var("PIIKILL_RAW").as_deref(),
        Ok("1") | Ok("true") | Ok("yes") | Ok("on")
    )
}

/// Decides how to rewrite `raw_command`.
pub fn decide(raw_command: &str, config: &Config) -> Decision {
    let command = raw_command.trim();
    if command.is_empty() || raw_mode_enabled() {
        return Decision::Keep;
    }
    let program = command.split_whitespace().next().unwrap_or_default();
    let compound = is_compound(command);
    if !has_command_chain(command)
        && !has_command_substitution(command)
        && (program == "piikill" || config.rewrite.skip_commands.iter().any(|c| c == program))
    {
        return Decision::Keep;
    }
    for pattern in &config.rewrite.skip_patterns {
        if let Ok(re) = regex::Regex::new(pattern)
            && re.is_match(command)
        {
            return Decision::Keep;
        }
    }
    let wrapped = if compound || is_builtin(program) || is_env_assignment(program) {
        format!("piikill exec -- bash -c {}", shell_quote(command))
    } else {
        let words = command.split_whitespace().map(shell_quote);
        format!("piikill exec -- {}", words.collect::<Vec<_>>().join(" "))
    };
    Decision::Wrap(wrapped)
}

/// Rewrites an argv command without losing argument boundaries. A single
/// argument is treated as a raw shell command string for explicit compound
/// commands; multiple arguments are treated as a literal argv vector.
pub fn decide_argv(args: &[String], config: &Config) -> Decision {
    if args.len() == 1 {
        return decide(&args[0], config);
    }
    if args.is_empty() || raw_mode_enabled() {
        return Decision::Keep;
    }
    let program = &args[0];
    if program == "piikill" || config.rewrite.skip_commands.iter().any(|c| c == program) {
        return Decision::Keep;
    }
    let command = args.iter().map(|arg| shell_quote(arg)).collect::<Vec<_>>().join(" ");
    let raw = args.join(" ");
    for pattern in &config.rewrite.skip_patterns {
        if let Ok(re) = regex::Regex::new(pattern)
            && re.is_match(&raw)
        {
            return Decision::Keep;
        }
    }
    let wrapped = if is_builtin(program) || is_env_assignment(program) {
        format!("piikill exec -- bash -c {}", shell_quote(&command))
    } else {
        format!("piikill exec -- {command}")
    };
    Decision::Wrap(wrapped)
}

/// Builds the Claude Code `PreToolUse` hook response for a piped payload.
///
/// Returns `None` when the payload is not a Bash tool call or when the
/// command is left untouched (fail-open: the hook then outputs nothing).
pub fn rewrite_hook_payload(payload: &Value, config: &Config) -> Option<Value> {
    let tool_name = payload.get("tool_name").and_then(Value::as_str)?;
    if tool_name != "Bash" {
        return None;
    }
    let tool_input = payload.get("tool_input")?;
    let command = tool_input.get("command").and_then(Value::as_str)?;
    let Decision::Wrap(rewritten) = decide(command, config) else {
        return None;
    };
    let mut updated_input = tool_input.clone();
    if let Some(obj) = updated_input.as_object_mut() {
        obj.insert("command".to_string(), json!(rewritten));
    }
    Some(json!({
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "updatedInput": updated_input,
        }
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;

    fn config() -> Config {
        Config::default()
    }

    #[test]
    fn wraps_simple_commands_directly() {
        assert_eq!(
            decide("git log -p", &config()),
            Decision::Wrap("piikill exec -- git log -p".to_string())
        );
        assert_eq!(
            decide("cargo test --all", &config()),
            Decision::Wrap("piikill exec -- cargo test --all".to_string())
        );
    }

    #[test]
    fn wraps_compound_commands_under_bash_c() {
        assert_eq!(
            decide("for i in 1 2; do echo $i; done", &config()),
            Decision::Wrap("piikill exec -- bash -c 'for i in 1 2; do echo $i; done'".to_string())
        );
        assert_eq!(
            decide("git log | grep secret", &config()),
            Decision::Wrap("piikill exec -- bash -c 'git log | grep secret'".to_string())
        );
        assert_eq!(
            decide("git commit -m \"fix bug\"", &config()),
            Decision::Wrap("piikill exec -- bash -c 'git commit -m \"fix bug\"'".to_string())
        );
    }

    #[test]
    fn wraps_shell_builtins_under_bash_dash_c() {
        // `export` is a builtin, so it needs `bash -c` — but it is also in the
        // default skip list; clear the list to exercise the builtin path.
        let mut config = Config::default();
        config.rewrite.skip_commands.clear();
        assert_eq!(
            decide("export FOO=bar", &config),
            Decision::Wrap("piikill exec -- bash -c 'export FOO=bar'".to_string())
        );
    }

    #[test]
    fn skips_allowlisted_and_piikill_commands() {
        assert_eq!(decide("cd /tmp", &config()), Decision::Keep);
        assert_eq!(decide("cd '/tmp/my repo'", &config()), Decision::Keep);
        assert_eq!(decide("cd ~/my-repo", &config()), Decision::Keep);
        assert_eq!(decide("pwd 'ordinary path'", &config()), Decision::Keep);
        assert_eq!(decide("pwd '$(cat .env)'", &config()), Decision::Keep);
        assert_eq!(decide("pwd '`cat .env`'", &config()), Decision::Keep);
        assert_eq!(decide("pwd", &config()), Decision::Keep);
        assert_eq!(decide("piikill exec -- git log", &config()), Decision::Keep);
        assert_eq!(decide("piikill scrub", &config()), Decision::Keep);
        assert!(matches!(
            decide("cd /repo && cat .env", &config()),
            Decision::Wrap(_)
        ));
        assert!(matches!(
            decide("piikill scrub && cat .env", &config()),
            Decision::Wrap(_)
        ));
        assert!(matches!(
            decide("pwd \"$(cat .env >&2)\"", &config()),
            Decision::Wrap(_)
        ));
        assert!(matches!(
            decide("pwd <(cat .env)", &config()),
            Decision::Wrap(_)
        ));
        assert!(matches!(
            decide("pwd \"`cat .env >&2`\"", &config()),
            Decision::Wrap(_)
        ));
        let payload = json!({
            "tool_name": "Bash",
            "tool_input": { "command": "pwd \"$(cat .env >&2)\"" }
        });
        assert!(rewrite_hook_payload(&payload, &config()).is_some());
    }

    #[test]
    fn skip_patterns_pass_commands_through() {
        let mut config = config();
        config.rewrite.skip_patterns = vec!["^docker .*$".to_string()];
        assert_eq!(decide("docker ps -a", &config), Decision::Keep);
        assert!(matches!(decide("git log -p", &config), Decision::Wrap(_)));
    }

    #[test]
    fn wraps_rtk_for_composability() {
        // rtk output is token-compressed first, then scrubbed by piikill.
        assert_eq!(
            decide("rtk git log", &config()),
            Decision::Wrap("piikill exec -- rtk git log".to_string())
        );
    }

    #[test]
    fn empty_command_is_kept() {
        assert_eq!(decide("   ", &config()), Decision::Keep);
    }

    #[test]
    fn shell_quote_escapes_single_quotes() {
        assert_eq!(shell_quote("plain"), "plain");
        assert_eq!(shell_quote("it's"), "'it'\\''s'");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(shell_quote("a b"), "'a b'");
    }

    #[test]
    fn hook_payload_rewrites_bash_calls() {
        let payload = json!({
            "tool_name": "Bash",
            "tool_input": { "command": "git log -p", "run_in_background": false }
        });
        let response = rewrite_hook_payload(&payload, &config()).expect("response");
        let out = &response["hookSpecificOutput"];
        assert_eq!(out["hookEventName"], "PreToolUse");
        assert!(out.get("permissionDecision").is_none());
        assert_eq!(out["updatedInput"]["command"], "piikill exec -- git log -p");
        // Untouched tool_input keys survive.
        assert_eq!(out["updatedInput"]["run_in_background"], false);
    }

    #[test]
    fn hook_payload_passes_through_non_bash_and_kept_commands() {
        let cd_payload = json!({ "tool_name": "Bash", "tool_input": { "command": "cd /tmp" } });
        assert!(rewrite_hook_payload(&cd_payload, &config()).is_none());
        let read_payload = json!({ "tool_name": "Read", "tool_input": { "file_path": "/x" } });
        assert!(rewrite_hook_payload(&read_payload, &config()).is_none());
    }
}
