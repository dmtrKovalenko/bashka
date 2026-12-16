use crate::analysis::Flag;
use crate::config::{NoConfig, base_name};
use crate::model::{Detail, Verdict};
use crate::parser::{self, Command, Ctx};
use crate::register_flag;

pub struct CleanupArtifacts;

/// Match the whole path. Removing "$tmp/file" still leaves "$tmp" behind.
fn removes(c: &Command, name: &str) -> bool {
    let mut args = c.arg_texts();
    let command = match base_name(&c.name) {
        "ignore" | "ensure" => args.next().unwrap_or_default(),
        other => other,
    };
    let mut paths = args.filter(|a| !a.starts_with('-'));
    let matches = |path: &str| {
        let path = path.trim_end_matches('/');
        path.strip_prefix('$') == Some(name)
            || path
                .strip_prefix("${")
                .and_then(|p| p.strip_suffix('}'))
                .is_some_and(|p| p.trim_end_matches(":?") == name)
    };
    match base_name(command) {
        "rm" | "rmdir" => paths.any(matches),
        "mv" => paths.next().is_some_and(matches),
        _ => false,
    }
}

fn cleans_up(c: &Command, name: &str) -> bool {
    if c.name != "trap" {
        return removes(c, name);
    }
    let mut args = c.arg_texts().skip_while(|a| *a == "--");
    let Some(action) = args.next() else {
        return false;
    };
    args.any(|a| matches!(a, "EXIT" | "0"))
        && parser::parse(action).is_ok_and(|trap| trap.commands().any(|cmd| removes(cmd, name)))
}

impl Flag for CleanupArtifacts {
    fn finalize(&mut self, ctx: &Ctx) -> Verdict {
        for temp in ctx.commands().filter(|c| base_name(&c.name) == "mktemp") {
            if temp.has_arg("--dry-run") || temp.short_flags().any(|f| f == 'u') {
                continue;
            }
            let assignment = ctx
                .assignments()
                .find(|a| a.span.contains(&temp.span.start));
            if let Some(a) = assignment
                && ctx.commands().any(|c| cleans_up(c, &a.name))
            {
                continue;
            }
            return Verdict::Yellow(
                Detail::new(
                    "no cleanup found for a temporary file or directory",
                    "The path created by mktemp may remain on disk after the script exits.",
                )
                .at(temp.span.clone())
                .fix("Remove the temporary path when finished or register an EXIT trap."),
            );
        }
        Verdict::Ignore
    }
}

register_flag! {
    id: "cleanup_artifacts",
    kind: Yellow,
    category: Path,
    description: "Creates a temporary path with mktemp without visible cleanup",
    config: NoConfig,
    build: |_cfg, _shared| CleanupArtifacts,
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use crate::model::FlagKind;

    #[test]
    fn reports_only_leftover_temp_paths() {
        for src in [
            "echo ok",
            "mktemp -u",
            "TMP=$(mktemp -d)\nignore rm -rf \"$TMP\"",
            "TMP=$(mktemp -d)\ntrap 'rm -rf \"$TMP\"' EXIT",
            "TMP=$(mktemp)\ntrap 'rm ${TMP}' 0",
            "TMP=$(mktemp -d)\nrm -rf \"$TMP\"",
            "TMP=$(mktemp)\nmv \"$TMP\" /usr/local/bin/tool",
            "TMP=$(mktemp -d)\ncleanup() { rmdir \"$TMP\"; }\ntrap cleanup EXIT",
        ] {
            assert!(!fires("cleanup_artifacts", src), "{src}");
        }
        for src in [
            "mktemp",
            "TMP=$(mktemp -d)\necho leaks",
            "TMP=$(mktemp)\ntrap 'echo bye' EXIT",
            "TMP=$(mktemp)\nrm -f \"$TMP2\"",
            "TMP=$(mktemp -d)\nrm -f \"$TMP/file\"",
            "A=$(mktemp)\nB=$(mktemp)\nrm -f \"$A\"",
        ] {
            assert_eq!(
                kind("cleanup_artifacts", src),
                Some(FlagKind::Yellow),
                "{src}"
            );
        }
    }
}
