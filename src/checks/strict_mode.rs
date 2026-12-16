use crate::analysis::Flag;
use crate::config::NoConfig;
use crate::model::{Detail, Verdict};
use crate::parser::{Command, Ctx};
use crate::register_flag;

#[derive(Default)]
pub struct StrictMode {
    errexit: bool,
    nounset: bool,
    pipefail: bool,
}

impl Flag for StrictMode {
    fn visit_command(&mut self, c: &Command) -> Verdict {
        if c.name == "set" {
            let args: Vec<_> = c.arg_texts().take_while(|a| *a != "--").collect();
            let enabled = |short: char, long: &str| {
                args.iter().any(|a| a.starts_with('-') && a.contains(short))
                    || args.windows(2).any(|w| w == ["-o", long])
            };
            self.errexit |= enabled('e', "errexit");
            self.nounset |= enabled('u', "nounset");
            self.pipefail |= args
                .windows(2)
                .any(|w| w[0].starts_with('-') && w[0].ends_with('o') && w[1] == "pipefail");
        }
        Verdict::Ignore
    }

    fn finalize(&mut self, ctx: &Ctx) -> Verdict {
        if ctx.commands().next().is_none() {
            return Verdict::Ignore;
        }
        let portable = ctx
            .source
            .lines()
            .next()
            .and_then(|s| s.strip_prefix("#!"))
            .is_some_and(|s| {
                s.split_whitespace()
                    .any(|word| matches!(crate::config::base_name(word), "sh" | "dash"))
            });
        let missing: Vec<_> = [
            (!self.errexit, "errexit"),
            (!self.nounset, "nounset"),
            (!portable && !self.pipefail, "pipefail"),
        ]
        .into_iter()
        .filter_map(|(missing, name)| missing.then_some(name))
        .collect();
        if missing.is_empty() {
            return Verdict::Ignore;
        }
        Verdict::Yellow(Detail::new(
            format!("strict shell options missing ({})", missing.join(", ")),
            "Check how the script handles failed commands and unset variables before it continues.",
        ))
    }
}

register_flag! {
    id: "strict_mode",
    kind: Yellow,
    category: Exec,
    description: "Missing errexit, nounset or pipefail (pipefail optional for sh and dash)",
    config: NoConfig,
    build: |_cfg, _shared| StrictMode::default(),
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;

    #[test]
    fn identifies_missing_options() {
        assert!(!fires("strict_mode", "set -euo pipefail"));
        assert!(!fires("strict_mode", "set -e\nset -u\nset -o pipefail"));
        assert!(!fires(
            "strict_mode",
            "set -o errexit -o nounset -o pipefail"
        ));
        assert!(!fires("strict_mode", "#!/bin/sh\nset -eu\necho ok"));
        assert!(fires("strict_mode", "echo hello"));
        assert!(titles("strict_mode", "set -e")[0].contains("(nounset, pipefail)"));
        assert!(!fires("strict_mode", "# nothing"));
    }
}
