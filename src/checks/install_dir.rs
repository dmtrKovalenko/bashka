use crate::analysis::Flag;
use crate::config::Recommended;
use crate::install_paths;
use crate::model::{Detail, Verdict};
use crate::parser::Ctx;
use crate::register_flag;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct InstallDirCfg {
    pub dirs: Vec<String>,
}

impl Default for InstallDirCfg {
    fn default() -> Self {
        Self::recommended()
    }
}

impl Recommended for InstallDirCfg {
    fn recommended() -> Self {
        Self {
            dirs: [
                "/usr/local/bin",
                "~/.local/bin",
                "$HOME/.local/bin",
                "${HOME}/.local/bin",
            ]
            .map(String::from)
            .to_vec(),
        }
    }
}

pub struct InstallDir {
    dirs: Vec<String>,
}

impl Flag for InstallDir {
    fn finalize(&mut self, ctx: &Ctx) -> Verdict {
        for c in ctx.commands().filter(|c| {
            matches!(
                crate::config::base_name(&c.name),
                "install" | "cp" | "mv" | "ln"
            )
        }) {
            for target in install_paths::targets(c) {
                let path = install_paths::fold_all(ctx, &target.text);
                // Copy, move and link also handle config files, libraries and backups.
                // Only treat them as binary installs when they name a bin directory.
                if crate::config::base_name(&c.name) != "install"
                    && !path.split('/').any(|part| matches!(part, "bin" | "sbin"))
                    && !target.text.to_ascii_uppercase().contains("BIN_DIR")
                {
                    continue;
                }
                if !["/", "~/", "$HOME/", "${HOME}/"]
                    .iter()
                    .any(|p| path.starts_with(p))
                    || install_paths::is_temp(&path)
                    || self
                        .dirs
                        .iter()
                        .any(|d| std::path::Path::new(&path).starts_with(d))
                {
                    continue;
                }
                return Verdict::Yellow(Detail::new(
                    format!("installs outside the usual binary directories (`{path}`)"),
                    "Check that the destination is intentional and that the program will be on your PATH.",
                ).at(target.span.clone()));
            }
        }
        Verdict::Ignore
    }
}

register_flag! {
    id: "install_dir",
    kind: Yellow,
    category: Path,
    description: "Installs to a known path outside the configured binary directories",
    config: InstallDirCfg,
    build: |cfg, _shared| InstallDir { dirs: cfg.dirs },
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;

    #[test]
    fn checks_only_visible_install_destinations() {
        assert!(fires("install_dir", "cp tool /opt/tool/bin/tool"));
        assert!(fires(
            "install_dir",
            "DIR=/opt/tools\ninstall tool $DIR/tool"
        ));
        assert!(fires(
            "install_dir",
            "install /usr/local/bin/t /usr/local/binary/t"
        ));
        assert!(!fires(
            "install_dir",
            "install -m755 tool /usr/local/bin/tool"
        ));
        assert!(!fires(
            "install_dir",
            "DIR=$HOME/.local/bin\ncp tool $DIR/tool"
        ));
        assert!(!fires(
            "install_dir",
            "mkdir -p /opt/data\ncp tool /tmp/tool"
        ));
        assert!(!fires("install_dir", "mv ~/.zshrc ~/.zshrc.backup"));
        assert!(!fires("install_dir", "echo hi\ninstall tool $UNKNOWN"));
    }
}
