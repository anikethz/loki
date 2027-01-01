//! Decides whether a saved URL applies to the page being filled.
//!
//! Rules:
//! - Only `http` and `https` pages match. A saved URL without a scheme means `https`.
//! - An `http` page matches only a URL saved as `http`.
//! - Hosts match on registrable domain, using the Public Suffix List including
//!   private suffixes, so `a.github.io` does not match `b.github.io`.
//! - IP addresses, single-label hosts such as `localhost`, and hosts that are
//!   themselves a public suffix need the same host and port.
//! - A URL that carries a user name or password never matches: it is the usual
//!   way to disguise one host as another (`https://example.com@evil.com`).
//! - One trailing dot is ignored (`example.com.` is `example.com`); a host with
//!   any other empty label never matches.

use url::{Host, Url};

pub fn matches(page_url: &str, saved_url: &str) -> bool {
    let Some(page) = Url::parse(page_url).ok().and_then(Site::from_url) else {
        return false;
    };
    let Some(saved) = parse_saved(saved_url).and_then(Site::from_url) else {
        return false;
    };
    if !page.secure && saved.secure {
        return false;
    }
    match (page.registrable_domain(), saved.registrable_domain()) {
        (Some(page), Some(saved)) => page == saved,
        (None, None) => page.host == saved.host && page.port == saved.port,
        _ => false,
    }
}

/// Parses a URL as typed by the user, who may have left out the scheme.
fn parse_saved(saved: &str) -> Option<Url> {
    let saved = saved.trim();
    if has_scheme(saved) {
        Url::parse(saved).ok()
    } else {
        // `example.com:8443` would otherwise be read as scheme `example.com`.
        Url::parse(&format!("https://{saved}")).ok()
    }
}

/// Whether the text starts with `scheme://`. A `://` later on, for example in a
/// query string, does not count.
fn has_scheme(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// The parts of a web address that matter for matching.
struct Site {
    secure: bool,
    /// Lower case and in ASCII (punycode) form for names, without a trailing dot.
    host: Host<String>,
    port: u16,
}

impl Site {
    fn from_url(url: Url) -> Option<Self> {
        let secure = match url.scheme() {
            "https" => true,
            "http" => false,
            _ => return None,
        };
        if !url.username().is_empty() || url.password().is_some() {
            return None;
        }
        let host = match url.host()? {
            Host::Domain(name) => {
                let name = name.strip_suffix('.').unwrap_or(name);
                if name.split('.').any(str::is_empty) {
                    return None;
                }
                Host::Domain(name.to_owned())
            }
            Host::Ipv4(address) => Host::Ipv4(address),
            Host::Ipv6(address) => Host::Ipv6(address),
        };
        Some(Self {
            secure,
            host,
            port: url.port_or_known_default()?,
        })
    }

    /// `None` for hosts that must be matched exactly.
    fn registrable_domain(&self) -> Option<&[u8]> {
        match &self.host {
            Host::Domain(name) if name.contains('.') => {
                psl::domain(name.as_bytes()).map(|domain| domain.as_bytes())
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::matches;

    #[track_caller]
    fn yes(page: &str, saved: &str) {
        assert!(matches(page, saved), "{page} should match {saved}");
    }

    #[track_caller]
    fn no(page: &str, saved: &str) {
        assert!(!matches(page, saved), "{page} should not match {saved}");
    }

    #[test]
    fn same_site_and_subdomains_match() {
        yes("https://example.com/login?x=1#y", "https://example.com");
        yes("https://www.example.com", "example.com");
        yes("https://example.com", "https://login.example.com/path");
        yes("https://a.b.example.co.uk", "example.co.uk");
        yes("https://example.com:8443/", "example.com");
        yes("https://example.com", "example.com:8443");
        yes("https://example.com", "  example.com  ");
        yes("https://example.com", "//example.com");
    }

    #[test]
    fn look_alike_hosts_do_not_match() {
        no("https://example.com.evil.com", "example.com");
        no("https://evil-example.com", "example.com");
        no("https://examp1e.com", "example.com");
        no("https://example.co", "example.com");
        no("https://example.com.co", "example.com");
        no("https://evil.com/example.com", "example.com");
        no("https://evil.com/?u=https://example.com", "example.com");
        no("https://evil.com#@example.com", "example.com");
        no("https://evil.com\\@example.com", "example.com");
        no("https://evil.com%2F@example.com", "evil.com");
        no("https://other.co.uk", "example.co.uk");
    }

    #[test]
    fn userinfo_never_matches() {
        no("https://example.com@evil.com", "example.com");
        no("https://example.com@evil.com", "evil.com");
        no("https://example.com:443@evil.com", "example.com");
        no("https://user:pass@example.com", "example.com");
        no("https://example.com", "https://user@example.com");
        no("https://evil.com", "https://example.com@evil.com");
        no("https://example.com", "https://example.com@evil.com");
        no("https://y.com", "mailto:x@y.com");
    }

    #[test]
    fn shared_suffixes_are_separate_sites() {
        no("https://a.github.io", "b.github.io");
        no("https://github.io", "a.github.io");
        no("https://a.github.io", "github.io");
        yes("https://a.github.io", "a.github.io");
        yes("https://www.a.github.io", "a.github.io");
        yes("https://github.io", "github.io");
        no("https://github.io:8443", "github.io");
        no("https://a.co.uk", "co.uk");
        no("https://co.uk", "a.co.uk");
        no("https://a.s3.amazonaws.com", "b.s3.amazonaws.com");
        no("https://a.pages.dev", "b.pages.dev");
        no("https://a.compute.amazonaws.com", "b.compute.amazonaws.com");
    }

    #[test]
    fn only_web_schemes_match() {
        for page in [
            "ftp://example.com",
            "file:///example.com",
            "javascript:alert(1)",
            "data:text/html,example.com",
            "blob:https://example.com/id",
            "chrome-extension://example.com",
            "ws://example.com",
            "about:blank",
            "example.com",
            "",
        ] {
            no(page, "example.com");
        }
        for saved in [
            "ftp://example.com",
            "javascript://example.com",
            "javascript:alert(1)",
            "data:text/html,x",
            "http:example.com",
            "",
            "   ",
            "https://",
        ] {
            no("https://example.com", saved);
        }
    }

    #[test]
    fn http_pages_need_an_http_entry() {
        no("http://example.com", "example.com");
        no("http://example.com", "https://example.com");
        yes("http://example.com", "http://example.com");
        yes("http://www.example.com", "HTTP://Example.com");
        yes("https://example.com", "http://example.com");
    }

    #[test]
    fn a_later_separator_is_not_a_scheme() {
        yes(
            "https://example.com",
            "example.com/?next=https://other.test",
        );
        no("https://other.test", "example.com/?next=https://other.test");
    }

    #[test]
    fn case_and_trailing_dots() {
        yes("HTTPS://EXAMPLE.COM", "Example.Com");
        yes("https://example.com.", "example.com");
        yes("https://example.com", "example.com.");
        yes("https://localhost.", "localhost");
        no("https://a.github.io.", "b.github.io");
        no("https://example.com..", "example.com");
        no("https://example.com", "example.com..");
        no("https://.example.com", "example.com");
        no("https://a..example.com", "example.com");
        no("https://.", "example.com");
    }

    #[test]
    fn international_names() {
        yes("https://bücher.de", "xn--bcher-kva.de");
        yes("https://xn--bcher-kva.de", "BÜCHER.de");
        // Cyrillic "а" in place of the Latin letter.
        no("https://\u{430}pple.com", "apple.com");
        // Public suffixes are recognised in their punycode form too.
        no("https://a.公司.cn", "b.公司.cn");
        no("https://a.xn--55qx5d.cn", "b.xn--55qx5d.cn");
    }

    #[test]
    fn ip_addresses_need_the_same_host_and_port() {
        yes("https://192.168.1.1/admin", "192.168.1.1");
        yes("https://192.168.1.1:443", "192.168.1.1");
        yes("http://192.168.1.1:8080", "http://192.168.1.1:8080");
        no("https://192.168.1.1:8443", "192.168.1.1");
        no("https://192.168.1.1", "192.168.1.1:8443");
        no("https://10.0.1.1", "192.168.1.1");
        no("https://192.168.1.1.evil.com", "192.168.1.1");
        no("https://evil.1.1", "192.168.1.1");
        yes("https://[::1]:8443", "[::1]:8443");
        yes("https://[0:0:0:0:0:0:0:1]", "[::1]");
        no("https://[::1]:8443", "[::1]");
        no("https://[::2]", "[::1]");
        no("https://[::ffff:127.0.0.1]", "127.0.0.1");
    }

    #[test]
    fn single_label_hosts_need_the_same_host_and_port() {
        yes("https://localhost", "localhost");
        yes("http://localhost:3000/x", "http://localhost:3000");
        yes("https://localhost:3000", "localhost:3000");
        no("https://localhost:3001", "localhost:3000");
        no("https://localhost", "localhost:3000");
        no("https://intranet", "localhost");
        no("https://app.localhost", "localhost");
        no("https://localhost", "app.localhost");
        no("https://localhost", "127.0.0.1");
    }
}
