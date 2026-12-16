//! The OpenCode adapter: a generated plugin file, because OpenCode has no
//! shell-command hook. The plugin vets `bash` tool calls with `dep-vet guard`
//! and throws, which is how an OpenCode plugin blocks a tool call.

use std::path::Path;

/// First line of every generated file. A file without it is the user's, and
/// is never replaced or removed.
pub const MARKER: &str = "// managed by dep-vet";

pub const FILE_NAME: &str = "dep-vet.ts";

const TEMPLATE: &str = r#"// managed by dep-vet: `dep-vet hook uninstall opencode` removes this file.
// Vets shell commands with dep-vet before OpenCode runs them.
import { spawnSync } from "node:child_process"
import { Plugin } from "@opencode/plugin"

const binary = __DEP_VET__
const strict = __STRICT__

function reason(stdout: string, stderr: string): string {
  try {
    const report = JSON.parse(stdout)
    const title = report?.packages?.[0]?.findings?.[0]?.title
    if (typeof title === "string" && title.length > 0) return title
  } catch {}
  const line = stderr.split("\n").find((entry) => entry.trim().length > 0)
  return (line ?? "").trim()
}

export default Plugin.define({
  id: "dep-vet",
  async setup(ctx) {
    await ctx.tool.hook("execute.before", (event) => {
      if (event.tool !== "bash" && event.tool !== "shell") return
      const input = event.input as { command?: string }
      if (typeof input?.command !== "string" || input.command.trim() === "") return
      const env = Object.fromEntries(
        Object.entries(process.env).filter(
          ([key]) =>
            !key.startsWith("DEPVET_") ||
            ["DEPVET_CACHE_DIR", "DEPVET_DEBUG", "DEPVET_CA_BUNDLE", "DEPVET_OFFLINE"].includes(key),
        ),
      )
      if (process.env.DEPVET_HOOK_TRUST_PROJECT_CONFIG === undefined) {
        env.DEPVET_IGNORE_PROJECT_CONFIG = "1"
      }
      const result = spawnSync(binary, ["guard", "--check", "--json", "--stdin"], {
        input: input.command,
        encoding: "utf8",
        timeout: 30000,
        env,
      })
      // No status means the guard did not answer: could not check, which is
      // never an allow in strict mode.
      const code = result.status ?? 3
      if (code === 2 || (strict && code !== 0)) {
        const detail = reason(result.stdout ?? "", result.stderr ?? "")
        throw new Error(`dep-vet blocked this command (exit ${code}): ${detail}`)
      }
    })
  },
})
"#;

/// The plugin source with this binary's path and the strict flag baked in.
pub fn plugin_source(executable: &Path, strict: bool) -> String {
    // JSON string escaping is valid TypeScript string escaping.
    let binary = serde_json::to_string(&executable.display().to_string())
        .unwrap_or_else(|_| "\"dep-vet\"".to_string());
    TEMPLATE
        .replace("__STRICT__", if strict { "true" } else { "false" })
        .replace("__DEP_VET__", &binary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_source_is_marked_and_bakes_in_the_path_and_strictness() {
        let source = plugin_source(Path::new("/opt/dep vet/dep-vet"), true);
        assert!(source.starts_with(MARKER), "{source}");
        assert!(source.contains(r#"const binary = "/opt/dep vet/dep-vet""#));
        assert!(source.contains("const strict = true"));
        assert!(source.contains(r#"["guard", "--check", "--json", "--stdin"]"#));
        let lenient = plugin_source(Path::new("/opt/dep-vet"), false);
        assert!(lenient.contains("const strict = false"));
    }

    #[test]
    fn a_path_with_quotes_stays_a_valid_typescript_string() {
        let source = plugin_source(Path::new(r#"/tmp/a"b\c"#), false);
        let line = source
            .lines()
            .find(|line| line.starts_with("const binary = "))
            .unwrap();
        assert!(line.contains(r#"\"b\\c"#), "{line}");
    }

    #[test]
    fn the_guard_child_does_not_inherit_checkout_policy() {
        let source = plugin_source(Path::new("/opt/dep-vet"), true);
        assert!(source.contains(r#"!key.startsWith("DEPVET_")"#), "{source}");
        assert!(source.contains("\"DEPVET_OFFLINE\""), "{source}");
        assert!(
            source.contains("DEPVET_IGNORE_PROJECT_CONFIG = \"1\""),
            "{source}"
        );
        assert!(
            source.contains("process.env.DEPVET_HOOK_TRUST_PROJECT_CONFIG === undefined"),
            "{source}"
        );
        assert!(source.contains("env,"), "{source}");
    }
}
