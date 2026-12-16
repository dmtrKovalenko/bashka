use crate::analysis::Flag;
use crate::config::{NoConfig, base_name};
use crate::model::{Detail, Verdict};
use crate::parser::{Command, Ctx};
use crate::register_flag;

pub struct TlsHardening;

fn hardened(c: &Command) -> bool {
    let https_only = c.has_arg("--proto==https")
        || c.args
            .windows(2)
            .any(|w| w[0].text == "--proto" && w[1].text == "=https");
    https_only && (c.has_arg("--tlsv1.2") || c.has_arg("--tlsv1.3"))
}

impl Flag for TlsHardening {
    fn finalize(&mut self, ctx: &Ctx) -> Verdict {
        for c in ctx.commands().filter(|c| base_name(&c.name) == "curl") {
            if hardened(c) || !super::network::urls(c, ctx).any(|u| crate::url::is_https(&u)) {
                continue;
            }
            return Verdict::Yellow(
                Detail::new(
                    "curl does not explicitly require both HTTPS and TLS 1.2 or newer",
                    "The allowed protocols and TLS versions may depend on local curl defaults.",
                )
                .at(c.span.clone())
                .fix("Use curl --proto '=https' --tlsv1.2 for HTTPS downloads."),
            );
        }
        Verdict::Ignore
    }
}

register_flag! {
    id: "tls_hardening",
    kind: Yellow,
    category: Domain,
    description: "HTTPS curl downloads without explicit HTTPS-only and TLS 1.2+ options",
    config: NoConfig,
    build: |_cfg, _shared| TlsHardening,
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;

    #[test]
    fn only_warns_for_unhardened_https_downloads() {
        let hardened = "curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs -o rustup.sh";
        assert!(!fires("tls_hardening", hardened));
        assert!(!fires(
            "tls_hardening",
            "curl --proto==https --tlsv1.3 https://x.io"
        ));
        assert!(fires(
            "tls_hardening",
            "curl --tlsv1.2 -sSf https://x.io -o x"
        ));
        assert!(fires("tls_hardening", "curl --proto '=https' https://x.io"));
        assert_eq!(
            titles(
                "tls_hardening",
                &format!("{hardened}\ncurl https://x.io\ncurl https://y.io")
            )
            .len(),
            1
        );
        assert!(!fires(
            "tls_hardening",
            "curl --version\nwget https://x.io\ncurl http://x.io"
        ));
    }
}
