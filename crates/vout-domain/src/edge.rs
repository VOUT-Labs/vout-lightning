pub fn is_edge_challenge<'a>(status: u16, header: impl Fn(&str) -> Option<&'a str>) -> bool {
    if status == 200 {
        return false;
    }
    let html = header("content-type")
        .and_then(|value| value.split(';').next())
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("text/html"));
    header("cf-mitigated").is_some()
        || (status == 403
            && html
            && header("server")
                .is_some_and(|server| server.trim().eq_ignore_ascii_case("cloudflare")))
}

#[cfg(test)]
mod tests {
    use super::is_edge_challenge;

    fn challenge(status: u16, headers: &[(&str, &str)]) -> bool {
        is_edge_challenge(status, |name| {
            headers
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| *value)
        })
    }

    #[test]
    fn only_the_challenge_itself_reads_as_an_unreachable_source() {
        assert!(challenge(403, &[("cf-mitigated", "challenge")]));
        assert!(challenge(503, &[("cf-mitigated", "")]));
        assert!(challenge(
            403,
            &[
                ("server", "Cloudflare"),
                ("content-type", "text/html; charset=UTF-8")
            ]
        ));
        assert!(!challenge(
            403,
            &[
                ("server", "cloudflare"),
                ("content-type", "application/json")
            ]
        ));
        assert!(!challenge(
            403,
            &[("server", "nginx"), ("content-type", "text/html")]
        ));
        assert!(!challenge(403, &[]));
        assert!(!challenge(
            500,
            &[("server", "cloudflare"), ("content-type", "text/html")]
        ));
        assert!(!challenge(200, &[("cf-mitigated", "challenge")]));
    }
}
