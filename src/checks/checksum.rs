use crate::analysis::Flag;
use crate::config::{NoConfig, Shared, base_name};
use crate::model::{Detail, Verdict};
use crate::parser::{Command, Ctx};
use crate::register_flag;

pub struct Checksum {
    shared: Shared,
}

/// A digest comparison or signature check anywhere in the script suppresses the
/// advisory. This does not prove which artifacts were checked.
fn verifies(c: &Command) -> bool {
    match base_name(&c.name) {
        "sha256sum" | "gsha256sum" | "sha512sum" | "shasum" | "b2sum" => {
            c.has_arg("-c") || c.has_arg("--check") || c.captured
        }
        "openssl" => c.has_arg("dgst") && (c.captured || c.has_arg("-verify")),
        "gpg" | "gpg2" => c.has_arg("--verify"),
        "gpgv" => true,
        "cosign" => c.has_arg("verify") || c.has_arg("verify-blob"),
        "minisign" => c.short_flags().any(|f| f == 'V'),
        _ => false,
    }
}

impl Flag for Checksum {
    fn finalize(&mut self, ctx: &Ctx) -> Verdict {
        if ctx.commands().any(verifies) {
            return Verdict::Ignore;
        }
        let Some(download) = ctx.commands().find(|c| {
            self.shared.is_network(&c.name)
                && !c.captured
                && super::network::urls(c, ctx).next().is_some()
        }) else {
            return Verdict::Ignore;
        };
        Verdict::Yellow(
            Detail::new(
                "no checksum or signature verification found for downloads",
                "A changed or corrupted download may be used without detection.",
            )
            .at(download.span.clone())
            .fix(
                "Check a pinned digest or verify the publisher's signature before using the file.",
            ),
        )
    }
}

register_flag! {
    id: "checksum",
    kind: Yellow,
    category: Remote,
    description: "Downloads files without a visible digest or signature check",
    config: NoConfig,
    build: |_cfg, shared| Checksum { shared: shared.clone() },
}

#[cfg(test)]
mod tests {
    use super::super::testing::*;
    use crate::model::FlagKind;

    #[test]
    fn one_advisory_unless_a_digest_or_signature_is_checked() {
        let src = "URL=https://x.io/$V/tool\ncurl -o tool \"$URL\"\n";
        assert_eq!(kind("checksum", src), Some(FlagKind::Yellow));
        assert_eq!(
            titles("checksum", &format!("{src}wget https://x.io/b")).len(),
            1
        );
        for check in [
            "sha256sum -c SHA256SUMS",
            "got=$(shasum -a 256 tool | cut -d' ' -f1)",
            "hash=$(openssl dgst -sha256 tool)",
            "gpg --verify tool.sig tool",
            "gpgv tool.sig tool",
            "cosign verify-blob --signature s tool",
            "minisign -Vm tool -P key",
            "openssl dgst -sha256 -verify key -signature sig tool",
        ] {
            assert!(!fires("checksum", &format!("{src}{check}")), "{check}");
        }
        assert!(fires("checksum", &format!("{src}sha256sum tool")));
        assert!(!fires("checksum", "echo no downloads"));
        assert!(!fires("checksum", "version=$(curl https://x.io/version)"));
    }
}
