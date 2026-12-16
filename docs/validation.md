# Corpus validation (2026-12-16)

`bashka --check` (verdict taken from the exit code) over every installer in `installers.toml`, with `follow_remote = "always"`; nothing is executed.

The harness supplies the top-level script on stdin without its origin URL. In a live pipeline, detecting the origin can suppress a `trusted_domains` advisory for same-site downloads.

Verdicts: DEAD 2, RED 16, YELLOW 43, CLEAN 0.

| installer | verdict | layers | findings | notes |
|---|---|---|---|---|
| k3s | DEAD | 1 | many_downloads, mutable_refs, obfuscation, persistence, privilege_escalation, staged_installer, strict_mode |  |
| pulumi | DEAD | 1 | checksum, cleanup_artifacts, many_downloads, strict_mode, tls_hardening, trusted_domains |  |
| atuin | RED | 1 | mutable_refs, sensitive_write×2 |  |
| bun | RED | 1 | staged_installer |  |
| cargo-binstall | RED | 1 | cleanup_artifacts, mutable_refs, staged_installer |  |
| clickhouse | RED | 1 | many_downloads, not_a_script, strict_mode |  |
| croc | RED | 1 | not_a_script, strict_mode |  |
| deno | RED | 1 | checksum, staged_installer, strict_mode, tls_hardening, trusted_domains |  |
| fermyon-spin | RED | 1 | checksum, staged_installer, tls_hardening |  |
| flux | RED | 1 | obfuscation, strict_mode |  |
| infisical | RED | 1 | checksum, obfuscation×2, package_repos, strict_mode, tls_hardening, trusted_domains |  |
| pyenv | RED | 1 | checksum, mutable_refs, remote_exec, strict_mode, tls_hardening | The harness could not fetch the [forwarded script](https://raw.githubusercontent.com/pyenv/pyenv-installer/master/bin/pyenv-installer). A separate scan found only `strict_mode`. |
| rustup | RED | 1 | staged_installer, strict_mode |  |
| rye | RED | 1 | staged_installer |  |
| sentry-cli | RED | 1 | checksum, privilege_escalation, staged_installer, tls_hardening, trusted_domains |  |
| surrealdb | RED | 1 | staged_installer, strict_mode |  |
| uv | RED | 1 | staged_installer, strict_mode |  |
| wasmer | RED | 1 | cleanup_artifacts, obfuscation×5, strict_mode, tls_hardening |  |
| bob | YELLOW | 1 | mutable_refs, strict_mode, tls_hardening |  |
| chezmoi | YELLOW | 1 | strict_mode |  |
| dagger | YELLOW | 1 | strict_mode, tls_hardening, trusted_domains |  |
| devbox | YELLOW | 1 | cleanup_artifacts, many_downloads, privilege_escalation |  |
| docker | YELLOW | 1 | many_downloads, strict_mode |  |
| duckdb | YELLOW | 1 | many_downloads, strict_mode, tls_hardening, trusted_domains |  |
| eget | YELLOW | 1 | checksum, mutable_refs, tls_hardening |  |
| fisher | YELLOW | 1 | strict_mode |  |
| flyctl | YELLOW | 1 | install_dir, strict_mode, tls_hardening, trusted_domains |  |
| fnm | YELLOW | 1 | cleanup_artifacts, mutable_refs, strict_mode |  |
| grype | YELLOW | 1 | many_downloads, strict_mode |  |
| gvm | YELLOW | 1 | strict_mode |  |
| helm | YELLOW | 1 | many_downloads, mutable_refs×2, privilege_escalation, strict_mode, tls_hardening, trusted_domains |  |
| heroku | YELLOW | 1 | privilege_escalation, strict_mode |  |
| homebrew | YELLOW | 1 | privilege_escalation, strict_mode |  |
| jabba | YELLOW | 1 | mutable_refs, strict_mode |  |
| just | YELLOW | 1 | mutable_refs |  |
| k3d | YELLOW | 1 | strict_mode |  |
| kustomize | YELLOW | 1 | strict_mode |  |
| mcfly | YELLOW | 1 | install_name, mutable_refs, strict_mode, tls_hardening |  |
| meilisearch | YELLOW | 1 | checksum, strict_mode, tls_hardening |  |
| mise | YELLOW | 1 | tls_hardening, trusted_domains |  |
| n | YELLOW | 1 | strict_mode |  |
| nix | YELLOW | 1 | strict_mode |  |
| nvm | YELLOW | 1 | strict_mode |  |
| oh-my-fish | YELLOW | 1 | strict_mode | <stdin>: shebang `fish` is not a bash dialect; findings may be incomplete |
| oh-my-zsh | YELLOW | 1 | privilege_escalation, strict_mode |  |
| ollama | YELLOW | 1 | checksum, many_downloads, package_repos, persistence, privilege_escalation, tls_hardening, trusted_domains |  |
| pnpm | YELLOW | 1 | strict_mode |  |
| railway | YELLOW | 1 | cleanup_artifacts, many_downloads, mutable_refs, privilege_escalation, strict_mode, tls_hardening |  |
| rke2 | YELLOW | 1 | many_downloads, persistence, strict_mode |  |
| sdkman | YELLOW | 1 | checksum, strict_mode, tls_hardening, trusted_domains |  |
| starship | YELLOW | 1 | cleanup_artifacts, privilege_escalation |  |
| syft | YELLOW | 1 | many_downloads, strict_mode |  |
| tailscale | YELLOW | 1 | checksum, many_downloads, package_repos, persistence, privilege_escalation, tls_hardening, trusted_domains |  |
| tilt | YELLOW | 1 | privilege_escalation, strict_mode |  |
| trivy | YELLOW | 1 | strict_mode |  |
| volta | YELLOW | 1 | checksum, cleanup_artifacts, strict_mode, tls_hardening, trusted_domains |  |
| wasmedge | YELLOW | 1 | mutable_refs, strict_mode |  |
| wasmtime | YELLOW | 1 | checksum, cleanup_artifacts, mutable_refs, strict_mode, tls_hardening |  |
| zinit | YELLOW | 1 | checksum, cleanup_artifacts, strict_mode, tls_hardening |  |
| zoxide | YELLOW | 1 | cleanup_artifacts, mutable_refs, privilege_escalation, strict_mode, tls_hardening |  |
| zplug | YELLOW | 1 | strict_mode |  |
