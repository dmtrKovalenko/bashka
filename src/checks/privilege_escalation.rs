use crate::analysis::Flag;
use crate::config::NoConfig;
use crate::model::{Detail, Verdict};
use crate::parser::Command;
use crate::register_flag;

pub struct PrivilegeEscalation {
    elevated: bool,
}

impl Flag for PrivilegeEscalation {
    fn visit_command(&mut self, c: &Command) -> Verdict {
        if !c.elevated || self.elevated {
            return Verdict::Ignore;
        }
        self.elevated = true;
        Verdict::Yellow(
            Detail::new(
                format!("runs `{}` as root", c.name),
                "Mistakes and malice alike get system-wide reach; you will likely be asked for your password.",
            )
            .at(c.span.clone()),
        )
    }
}

register_flag! {
    id: "privilege_escalation",
    kind: Yellow,
    category: Exec,
    description: "Elevates privileges with sudo or doas",
    config: NoConfig,
    build: |_cfg, _shared| PrivilegeEscalation { elevated: false },
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use crate::model::FlagKind;

    #[test]
    fn only_warns_on_escalation() {
        assert_eq!(
            kind("privilege_escalation", "sudo install tool /usr/local/bin"),
            Some(FlagKind::Yellow)
        );
        assert_eq!(
            kind("privilege_escalation", "$SUDO apt-get install -y x"),
            Some(FlagKind::Yellow)
        );
        assert_eq!(
            kind(
                "privilege_escalation",
                "curl -fsSL https://x.io/t -o t\ninstall t ~/.local/bin"
            ),
            None
        );
        assert_eq!(kind("privilege_escalation", "echo not an installer"), None);
    }
}
