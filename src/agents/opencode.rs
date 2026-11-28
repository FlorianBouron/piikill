//! OpenCode integration: a lightweight TypeScript plugin that pipes tool
//! output through `piikill scrub`.
//!
//! Global: `~/.config/opencode/plugins/piikill.ts`;
//! project: `./.opencode/plugins/piikill.ts`.

use std::path::{Path, PathBuf};

use anyhow::Result;

use super::{Status, remove_file_if_exists, write_file};

pub fn locations(home: &Path, project: &Path, global: bool) -> PathBuf {
    let root = if global {
        home.join(".config").join("opencode")
    } else {
        project.join(".opencode")
    };
    root.join("plugins").join("piikill.ts")
}

const PLUGIN_SOURCE: &str = r#"// piikill — installed by `piikill init`.
// Pipes tool output through `piikill scrub` so the model never sees raw PII.
// Requires the `piikill` binary on PATH; failures fail open (output passes
// through unmodified).

declare const Bun: {
  spawnSync: (
    cmd: string[],
    opts: { stdin: Uint8Array; stdout: string; stderr: string },
  ) => { exitCode: number; stdout: Uint8Array };
};

const scrub = (text: string): string => {
  try {
    const proc = Bun.spawnSync(["piikill", "scrub"], {
      stdin: new TextEncoder().encode(text),
      stdout: "pipe",
      stderr: "pipe",
    });
    if (proc.exitCode === 0) {
      return new TextDecoder().decode(proc.stdout);
    }
  } catch {
    // piikill missing or failed: pass the output through untouched.
  }
  return text;
};

export const PiikillPlugin = async () => ({
  "tool.execute.after": async (_input: unknown, output: { output?: string }) => {
    if (output && typeof output.output === "string" && output.output.length > 0) {
      output.output = scrub(output.output);
    }
    return output;
  },
});
"#;

pub fn install(home: &Path, project: &Path, global: bool) -> Result<String> {
    let plugin_path = locations(home, project, global);
    let existing = std::fs::read_to_string(&plugin_path).unwrap_or_default();
    if existing == PLUGIN_SOURCE {
        return Ok("(already up to date)".to_string());
    }
    write_file(&plugin_path, PLUGIN_SOURCE)?;
    Ok("tool.execute.after plugin".to_string())
}

pub fn uninstall(home: &Path, project: &Path, global: bool) -> Result<String> {
    let plugin_path = locations(home, project, global);
    if remove_file_if_exists(&plugin_path)? {
        Ok("plugin".to_string())
    } else {
        Ok("(nothing to remove)".to_string())
    }
}

pub fn status(home: &Path, project: &Path, global: bool) -> Status {
    let plugin_path = locations(home, project, global);
    let scope = if global { "global" } else { "project" };
    if plugin_path.exists() {
        Status::Installed(format!("({scope}) plugins/piikill.ts"))
    } else {
        Status::Missing
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plugin_source_mentions_scrub_subcommand() {
        assert!(PLUGIN_SOURCE.contains("piikill"));
        assert!(PLUGIN_SOURCE.contains("scrub"));
        assert!(PLUGIN_SOURCE.contains("tool.execute.after"));
    }

    #[test]
    fn install_and_uninstall_round_trip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().join("home");
        let project = dir.path().join("project");
        std::fs::create_dir_all(&home).expect("home");
        std::fs::create_dir_all(&project).expect("project");
        install(&home, &project, false).expect("install");
        let path = locations(&home, &project, false);
        assert!(path.exists());
        assert!(matches!(status(&home, &project, false), Status::Installed(_)));
        install(&home, &project, false).expect("reinstall idempotent");
        uninstall(&home, &project, false).expect("uninstall");
        assert!(!path.exists());
    }
}
