//! Site matching rules from the plan and `loki_core::matching`.

use loki_core::matching::matches;

#[track_caller]
fn yes(page: &str, saved: &str) {
    assert!(
        matches(page, saved),
        "page {page:?} should match saved {saved:?}"
    );
}

#[track_caller]
fn no(page: &str, saved: &str) {
    assert!(
        !matches(page, saved),
        "page {page:?} must NOT match saved {saved:?}"
    );
}

#[test]
fn same_registrable_domain_matches() {
    yes("https://example.com/", "https://example.com");
    yes(
        "https://example.com/account?next=1#top",
        "https://example.com/login",
    );
    yes("https://login.example.com/", "https://example.com");
    yes("https://example.com/", "https://login.example.com");
    yes("https://www.example.com/", "https://accounts.example.com");
    yes("https://www.example.co.uk/", "https://example.co.uk");
    yes("HTTPS://EXAMPLE.COM/", "https://example.com");
    yes("https://example.com/", "HTTPS://Example.COM");
    yes("https://a.github.io/", "https://a.github.io");
    yes("https://x.a.github.io/", "https://a.github.io");
}

#[test]
fn saved_url_without_scheme_means_https() {
    yes("https://example.com/", "example.com");
    yes("https://www.example.com/x", "example.com/login");
    no("http://example.com/", "example.com");
}

#[test]
fn look_alike_domains_do_not_match() {
    for page in [
        "https://example.com.evil.com/",
        "https://evil-example.com/",
        "https://evilexample.com/",
        "https://examp1e.com/",
        "https://example.co/",
        "https://example.org/",
        "https://example.com@evil.com/",
        "https://example.com:443@evil.com/",
        "https://evil.com/example.com",
        "https://evil.com/?u=https://example.com",
        "https://evil.com/#https://example.com",
        "https://evil.com\\@example.com/",
        "https://\u{0435}xample.com/",
    ] {
        no(page, "https://example.com");
    }
}

#[test]
fn shared_suffixes_keep_sites_apart() {
    no("https://b.github.io/", "https://a.github.io");
    no("https://a.github.io/", "https://github.io");
    no("https://github.io/", "https://a.github.io");
    no("https://other.co.uk/", "https://example.co.uk");
    no("https://co.uk/", "https://example.co.uk");
    no("https://example.co.uk/", "https://co.uk");
    no("https://b.herokuapp.com/", "https://a.herokuapp.com");
    no("https://b.blogspot.com/", "https://a.blogspot.com");
}

#[test]
fn http_pages_never_get_https_logins() {
    no("http://example.com/", "https://example.com");
    no("http://example.com:443/", "https://example.com");
    yes("http://example.com/", "http://example.com");
    yes("http://www.example.com/", "http://example.com");
}

#[test]
fn addresses_and_single_labels_need_the_same_host_and_port() {
    yes("https://localhost/", "https://localhost");
    yes("https://localhost:443/", "https://localhost");
    yes("http://localhost:3000/a", "http://localhost:3000");
    no("http://localhost:3001/", "http://localhost:3000");
    no("http://localhost/", "http://localhost:3000");
    yes("https://192.168.1.10/", "https://192.168.1.10");
    no("https://192.168.1.11/", "https://192.168.1.10");
    no("https://10.168.1.10/", "https://192.168.1.10");
    no("http://127.0.0.1:8081/", "http://127.0.0.1:8080");
    yes("http://127.0.0.1:8080/", "http://127.0.0.1:8080");
    yes("https://[::1]:8443/", "https://[::1]:8443");
    no("https://[::2]:8443/", "https://[::1]:8443");
    no("http://127.0.0.1/", "http://localhost");
    yes("https://intranet/", "https://intranet");
    no("https://intranet.evil.com/", "https://intranet");
    yes("https://github.io/", "https://github.io");
    no("https://github.io:8443/", "https://github.io");
}

#[test]
fn internationalised_names_compare_in_one_form() {
    yes("https://xn--mnchen-3ya.de/", "https://m\u{fc}nchen.de");
    no("https://munchen.de/", "https://m\u{fc}nchen.de");
}

#[test]
fn only_web_pages_match() {
    for page in [
        "file:///C:/example.com",
        "ftp://example.com/",
        "ws://example.com/",
        "javascript:alert(1)//example.com",
        "data:text/html,https://example.com",
        "chrome://settings",
        "chrome-extension://example.com/x.html",
        "blob:https://example.com/uuid",
        "about:blank",
        "example.com",
        "",
        "https://",
        "not a url",
    ] {
        no(page, "https://example.com");
    }
    for saved in [
        "",
        "   ",
        "https://",
        "ftp://example.com",
        "not a url",
        "com",
    ] {
        no("https://example.com/", saved);
    }
}
