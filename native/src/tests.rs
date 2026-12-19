use super::*;

const ANCHOR: &str = "11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=";

#[test]
fn only_local_plaintext_and_no_credentials() {
    assert_eq!(
        origin("https://example.com/proxy/").ok().unwrap(),
        "https://example.com/proxy"
    );
    assert!(origin("http://127.0.0.1:8080").is_ok());
    for bad in [
        "http://example.com",
        "https://user@example.com",
        "https://example.com#fragment",
        "https://example.com?a=b",
        "file:///tmp/x",
    ] {
        assert!(origin(bad).is_err());
    }
}

#[test]
fn unactivated_cannot_grant_a_feature() {
    let temp = tempfile::tempdir().unwrap();
    let mut args = [
        "status",
        "https://example.com",
        "tpt_test",
        ANCHOR,
        "1.0.0",
        temp.path().to_str().unwrap(),
        "",
        "",
    ];
    let r = run(args).ok().unwrap();
    assert_eq!(r.0["activated"].to_bytes(), b"false");
    assert!(!r.0.contains_key("valid"));
    for (method, error) in [
        ("validate", "not_activated"),
        ("activate", "invalid_request"),
        ("download", "invalid_request"),
        ("other", "invalid_request"),
    ] {
        args[0] = method;
        assert_eq!(
            run(args).err().unwrap().0["error"].to_bytes(),
            error.as_bytes()
        );
    }
}

#[test]
fn never_overwrite_a_file() {
    let file = tempfile::NamedTempFile::new().unwrap();
    for method in ["download", "public_download"] {
        let result = run([
            method,
            "https://example.com",
            "demo",
            ANCHOR,
            "1.0.0",
            "",
            file.path().to_str().unwrap(),
            "linux/x64/archive",
        ]);
        assert_eq!(
            result.err().unwrap().0["error"].to_bytes(),
            b"destination_exists"
        );
    }
}

#[test]
fn c_abi_rejects_bad_input_and_never_returns_private_errors() {
    // SAFETY: all C strings and the handle outlive their uses.
    unsafe {
        let p = ptr::null();
        let r = talos_call_v1(c"\xff".as_ptr(), p, p, p, p, p, p, p);
        assert_eq!(
            CStr::from_ptr(talos_read_v1(r, c"error".as_ptr())).to_bytes(),
            b"invalid_utf8"
        );
        assert_eq!(
            CStr::from_ptr(talos_read_v1(r, c"valid".as_ptr())).to_bytes(),
            b""
        );
        talos_free_v1(r);
        talos_free_v1(ptr::null_mut());
    }
    let failure = Reply::from(Error::Network("sensitive".into()));
    assert_eq!(failure.0.len(), 1);
    assert_eq!(failure.0["error"].to_bytes(), b"network");
}
