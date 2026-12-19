//! Versioned, synchronous C ABI. No session pointers cross the boundary.
//! Persist the binding with the Rust SDK and serialize access per product.
#![deny(unsafe_op_in_unsafe_fn)]

use fs2::FileExt;
use std::{
    collections::BTreeMap,
    ffi::{c_char, CStr, CString},
    fs::{self, OpenOptions},
    path::Path,
    ptr,
};
use talos_sdk::{
    default_state_path, hash_license_key, Error, LicenseState, PublicUpdateClient,
    PublicUpdateOptions, TalosClient, TalosOptions, UpdateInfo,
};
use url::{Host, Url};

#[derive(Default)]
pub struct Reply(BTreeMap<&'static str, CString>);

impl Reply {
    fn set(&mut self, key: &'static str, value: impl ToString) {
        // Reject invalid protocol strings instead of exposing truncated fields.
        self.0.insert(
            key,
            CString::new(value.to_string()).expect("invalid response field"),
        );
    }

    fn failure(code: &str) -> Self {
        let mut out = Self::default();
        out.set("error", code);
        out
    }

    fn license(&mut self, state: LicenseState) {
        self.set("decision", state.decision.as_str());
        self.set("valid", state.is_valid());
        self.set("offline", state.is_offline);
        if let Some(expiry) = state.license_expires_at {
            self.set("expires", expiry);
        }
        if let Some(deadline) = state.grace_until {
            self.set("grace_until", deadline);
        }
        if state.is_valid() {
            self.set("features", serde_json::Value::Object(state.features));
        }
    }
}

impl From<Error> for Reply {
    fn from(err: Error) -> Self {
        // Neither file paths nor raw server or transport messages cross the ABI.
        match err {
            Error::Api { status, code } => {
                let mut out = Self::failure("api");
                out.set("status", status);
                if let Some(code) = code.filter(|s| {
                    s.len() <= 80 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                }) {
                    out.set("code", code);
                }
                out
            }
            Error::NotActivated => Self::failure("not_activated"),
            Error::Signature(_) => Self::failure("verification"),
            Error::InvalidResponse(_) => Self::failure("invalid_response"),
            Error::Network(_) => Self::failure("network"),
            Error::Usage(_) => Self::failure("configuration"),
            Error::Io(_) => Self::failure("io"),
            _ => Self::failure("internal"),
        }
    }
}

impl From<std::io::Error> for Reply {
    fn from(_: std::io::Error) -> Self {
        Self::failure("io")
    }
}

fn origin(raw: &str) -> Result<String, Reply> {
    let bad = || Reply::failure("invalid_server");
    let url = Url::parse(raw).map_err(|_| bad())?;
    let local = match url.host() {
        Some(Host::Ipv4(ip)) => ip.is_loopback(),
        Some(Host::Ipv6(ip)) => ip.is_loopback(),
        Some(Host::Domain(s)) => s == "localhost",
        None => false,
    };
    if !(url.scheme() == "https" || url.scheme() == "http" && local)
        || url.host().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
    {
        return Err(bad());
    }
    Ok(url.as_str().trim_end_matches('/').to_string())
}

enum Updates<'a> {
    Public(&'a PublicUpdateClient),
    Licensed(&'a TalosClient),
}

fn update(client: Updates<'_>, dest: &str, target: &str) -> Result<Reply, Reply> {
    let mut out = Reply::default();
    let info: Option<UpdateInfo> = match client {
        Updates::Public(c) => c.check_for_update(Default::default())?,
        Updates::Licensed(c) => c.check_for_update(Default::default())?,
    };
    out.set("available", info.is_some());
    let Some(info) = info else { return Ok(out) };
    out.set("version", &info.version);
    out.set("sequence", info.release_seq);
    out.set("mandatory", info.mandatory);
    let targets: Vec<_> = info
        .artifacts
        .iter()
        .map(|a| format!("{}/{}/{}", a.platform, a.arch, a.kind))
        .collect();
    out.set("targets", serde_json::json!(targets));
    if dest.is_empty() {
        return Ok(out);
    }
    let mut selection = info
        .artifacts
        .iter()
        .zip(targets)
        .filter(|(_, t)| t == target);
    let Some((file, _)) = selection.next() else {
        return Err(Reply::failure("no_artifact"));
    };
    if selection.next().is_some() {
        return Err(Reply::failure("ambiguous_artifact"));
    }
    // Use a fresh staging directory on the destination filesystem. A hard link
    // publishes verified bytes atomically and cannot clobber an existing file.
    let path = Path::new(dest);
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let stage = tempfile::Builder::new()
        .prefix(".talos-")
        .tempdir_in(parent)?;
    let tmp = stage.path().join("download");
    let artifact = match client {
        Updates::Public(c) => c.download_update(&info, &tmp, Some(file), None)?,
        Updates::Licensed(c) => c.download_update(&info, &tmp, Some(file), None)?,
    };
    fs::hard_link(&tmp, path)?;
    out.set("sha256", artifact.sha256);
    out.set("downloaded", true);
    Ok(out)
}

fn run([method, url, token, anchor, version, dir, arg, target]: [&str; 8]) -> Result<Reply, Reply> {
    let server_url = origin(url)?;
    if token.is_empty()
        || token.len() > 256
        || !token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        || anchor.is_empty()
        || version.is_empty()
        || version.len() > 128
    {
        return Err(Reply::failure("configuration"));
    }
    let public = matches!(method, "public_check" | "public_download");
    let download = matches!(method, "download" | "public_download");
    if !matches!(
        method,
        "public_check"
            | "public_download"
            | "download"
            | "check"
            | "activate"
            | "validate"
            | "heartbeat"
            | "deactivate"
            | "status"
    ) || (download || method == "activate") != !arg.is_empty()
        || download != !target.is_empty()
    {
        return Err(Reply::failure("invalid_request"));
    }
    if download && Path::new(arg).symlink_metadata().is_ok() {
        return Err(Reply::failure("destination_exists"));
    }
    let scope = hash_license_key(&format!("native-v1:{server_url}:{token}:{anchor}:{public}"));
    let path = if dir.is_empty() {
        default_state_path(&scope)
    } else {
        let root = Path::new(dir);
        if !root.is_absolute() {
            return Err(Reply::failure("absolute_state_dir_required"));
        }
        root.join(&scope).join("state.bin")
    };
    fs::create_dir_all(path.parent().ok_or_else(|| Reply::failure("io"))?)?;
    let guard = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(path.with_extension("native-lock"))?;
    guard
        .try_lock_exclusive()
        .map_err(|_| Reply::failure("state_busy"))?;
    if public {
        let c = PublicUpdateClient::new(PublicUpdateOptions {
            server_url,
            product_token: token.into(),
            anchor_public_key: anchor.into(),
            app_version: Some(version.into()),
            state_path: Some(path),
            ..Default::default()
        })?;
        return update(Updates::Public(&c), arg, target);
    }
    let c = TalosClient::new(TalosOptions {
        server_url,
        product_token: token.into(),
        anchor_public_key: Some(anchor.into()),
        app_version: Some(version.into()),
        state_path: Some(path),
        ..Default::default()
    })?;
    let mut out = Reply::default();
    match method {
        "activate" => out.license(c.activate(arg)?),
        "validate" => out.license(c.validate()?),
        "heartbeat" => out.license(c.heartbeat()?),
        "deactivate" => c.deactivate()?,
        "status" => (),
        "check" | "download" => return update(Updates::Licensed(&c), arg, target),
        _ => return Err(Reply::failure("invalid_request")),
    }
    out.set("activated", c.is_activated());
    Ok(out)
}

/// # Safety
/// Pass null or valid, NUL-terminated UTF-8 strings that live until this call returns.
/// Free the resulting handle with talos_free_v1 exactly once.
#[no_mangle]
pub unsafe extern "C" fn talos_call_v1(
    method: *const c_char,
    url: *const c_char,
    token: *const c_char,
    anchor: *const c_char,
    version: *const c_char,
    dir: *const c_char,
    arg: *const c_char,
    target: *const c_char,
) -> *mut Reply {
    let reply = std::panic::catch_unwind(|| {
        let mut fields = [""; 8];
        for (s, p) in fields
            .iter_mut()
            .zip([method, url, token, anchor, version, dir, arg, target])
        {
            if !p.is_null() {
                // SAFETY: the caller guarantees the lifetime of each C string.
                let Ok(v) = unsafe { CStr::from_ptr(p) }.to_str() else {
                    return Reply::failure("invalid_utf8");
                };
                *s = v;
            }
        }
        run(fields).unwrap_or_else(|e| e)
    })
    .unwrap_or_else(|_| Reply::failure("internal"));
    Box::into_raw(Box::new(reply))
}

/// # Safety
/// Handle must be live and key must be a C string. Returned memory belongs to
/// the handle and expires at talos_free_v1. Missing fields are empty strings.
#[no_mangle]
pub unsafe extern "C" fn talos_read_v1(reply: *const Reply, key: *const c_char) -> *const c_char {
    if reply.is_null() || key.is_null() {
        return ptr::null();
    }
    // SAFETY: both arguments have been checked for null and are borrowed for this call.
    let (r, k) = unsafe { (&*reply, CStr::from_ptr(key)) };
    r.0.get(k.to_str().unwrap_or_default())
        .map_or(c"".as_ptr(), |s| s.as_ptr())
}

/// # Safety
/// Pass null or a live, uniquely owned handle from talos_call_v1.
#[no_mangle]
pub unsafe extern "C" fn talos_free_v1(reply: *mut Reply) {
    if !reply.is_null() {
        // SAFETY: ownership transfers back to Rust exactly once.
        drop(unsafe { Box::from_raw(reply) });
    }
}

#[cfg(test)]
mod tests;
