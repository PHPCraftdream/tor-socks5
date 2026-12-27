impl std::fmt::Debug for super::BridgeSource {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BridgeSource")
            .field("label", &self.label)
            .field("url", &"<redacted>")
            .field("header_count", &self.headers.len())
            .field("cookie_count", &self.cookies.len())
            .field(
                "allow_credentials_cross_origin",
                &self.allow_credentials_cross_origin,
            )
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::super::BridgeSource;

    fn source() -> BridgeSource {
        BridgeSource {
            label: "lbl".into(),
            url: "https://secret.example.invalid/list?token=hunter2".into(),
            headers: vec!["Authorization: Bearer hunter2".into()],
            cookies: vec!["session=hunter2".into()],
            allow_credentials_cross_origin: true,
        }
    }

    #[test]
    fn debug_hides_url_headers_and_cookies_in_normal_and_pretty() {
        let s = source();
        for dbg in [format!("{s:?}"), format!("{s:#?}")] {
            assert!(
                !dbg.contains("hunter2"),
                "cookie/header/URL value leaked: {dbg}"
            );
            assert!(!dbg.contains("secret.example.invalid"), "URL leaked: {dbg}");
            assert!(dbg.contains("header_count: 1"), "{dbg}");
            assert!(dbg.contains("cookie_count: 1"), "{dbg}");
            assert!(
                dbg.contains("allow_credentials_cross_origin: true"),
                "{dbg}"
            );
        }
    }
}
