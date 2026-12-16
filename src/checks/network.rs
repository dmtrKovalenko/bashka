use crate::parser::{Command, Ctx};

/// Options whose value is the next word, so that word is never the destination.
fn takes_value(tool: &str, opt: &str) -> bool {
    match tool {
        "curl" => matches!(
            opt,
            "-X" | "--request"
                | "-d"
                | "--data"
                | "--data-raw"
                | "--data-binary"
                | "--data-urlencode"
                | "--json"
                | "-F"
                | "--form"
                | "--form-string"
                | "-H"
                | "--header"
                | "-o"
                | "--output"
                | "-A"
                | "--user-agent"
                | "-e"
                | "--referer"
                | "-b"
                | "--cookie"
                | "-c"
                | "--cookie-jar"
                | "-T"
                | "--upload-file"
                | "-w"
                | "--write-out"
                | "-u"
                | "--user"
                | "-x"
                | "--proxy"
                | "-E"
                | "--cert"
                | "--key"
                | "--cacert"
                | "--capath"
                | "--resolve"
                | "--max-time"
                | "--connect-timeout"
                | "--retry"
                | "--retry-delay"
                | "--max-redirs"
                | "--proto"
                | "--proto-redir"
        ),
        "wget" => matches!(
            opt,
            "-O" | "--output-document"
                | "-P"
                | "--directory-prefix"
                | "-o"
                | "--output-file"
                | "-a"
                | "--append-output"
                | "-U"
                | "--user-agent"
                | "-T"
                | "--timeout"
                | "-t"
                | "--tries"
                | "--header"
                | "--post-data"
                | "--post-file"
                | "--body-data"
                | "--body-file"
                | "--method"
        ),
        _ => false,
    }
}

/// The request's positional operands: option values (`-d body`, `-H hdr`) are dropped, and an
/// explicit `--url X` counts as one.
pub(super) fn operands(c: &Command) -> Vec<&str> {
    let tool = crate::config::base_name(&c.name);
    let args: Vec<&str> = c.arg_texts().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let a = args[i];
        if let Some(url) = a.strip_prefix("--url=") {
            out.push(url);
            i += 1;
            continue;
        }
        if a == "--url" || a == "--" {
            if let Some(v) = args.get(i + 1) {
                out.push(*v);
            }
            i += 2;
            continue;
        }
        if a.starts_with('-') && a.len() > 1 {
            i += if takes_value(tool, a) && args.get(i + 1).is_some() {
                2
            } else {
                1
            };
            continue;
        }
        out.push(a);
        i += 1;
    }
    out
}

/// Resolve simple URL variables only where a downloader consumes them. A documentation
/// link in a variable, header or request body alone is not a download.
pub(super) fn urls<'a>(c: &'a Command, ctx: &'a Ctx) -> impl Iterator<Item = String> + 'a {
    operands(c).into_iter().filter_map(move |target| {
        let url = if target.starts_with('$') {
            crate::install_paths::fold_all(ctx, target)
        } else {
            target.to_owned()
        };
        (url.starts_with("https://") || url.starts_with("http://")).then_some(url)
    })
}
