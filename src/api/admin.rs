use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Write};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::path::Path;
use std::sync::Arc;

use anyhow::{Context, Result, ensure};
use axum::body::Body;
use axum::extract::State;
use axum::http::{Request, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use subtle::ConstantTimeEq;

use super::{is_loopback_authority, json_err};

pub(super) fn authorization(config_path: &Path) -> Result<Arc<str>> {
    let mut path = config_path.to_owned();
    path.add_extension("admin-password");
    let password = load_or_create(&path)
        .with_context(|| format!("load or create admin password at {}", path.display()))?;
    tracing::info!(username = "admin", password_file = %path.display(), "control API credentials");
    let encoded = STANDARD.encode(format!("admin:{password}"));
    Ok(format!("Basic {encoded}").into())
}

fn load_or_create(path: &Path) -> Result<String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            let mut random = [0; 24];
            getrandom::fill(&mut random).context("generate admin password")?;
            let password = URL_SAFE_NO_PAD.encode(random);
            writeln!(file, "{password}")?;
            file.sync_all()?;
            Ok(password)
        }
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let metadata = path.symlink_metadata()?;
            ensure!(metadata.is_file(), "expected a regular password file");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                ensure!(
                    metadata.permissions().mode() & 0o077 == 0,
                    "password file must be private (chmod 600)"
                );
            }
            let contents = fs::read_to_string(path)?;
            let password = contents.trim_end_matches(['\r', '\n']);
            ensure!(
                password.len() >= 16 && password.bytes().all(|b| b.is_ascii_graphic()),
                "expected at least 16 printable ASCII characters without spaces"
            );
            Ok(password.to_owned())
        }
        Err(e) => Err(e.into()),
    }
}

// Only accept literal IPv4 addresses or localhost, never arbitrary DNS names.
fn valid_remote_origin(req: &Request<Body>) -> bool {
    let mut hosts = req.headers().get_all(header::HOST).iter();
    let Some(host) = hosts.next().and_then(|h| h.to_str().ok()) else {
        return false;
    };
    if hosts.next().is_some()
        || !(host.parse::<SocketAddrV4>().is_ok()
            || host.parse::<Ipv4Addr>().is_ok()
            || is_loopback_authority(host, false))
        || req.uri().authority().is_some_and(|a| a.as_str() != host)
    {
        return false;
    }
    let mut origins = req.headers().get_all(header::ORIGIN).iter();
    if let Some(origin) = origins.next()
        && (origins.next().is_some()
            || origin.to_str().ok().and_then(|o| o.strip_prefix("http://")) != Some(host))
    {
        return false;
    }
    req.headers()
        .get_all("sec-fetch-site")
        .iter()
        .all(|v| matches!(v.to_str(), Ok("same-origin" | "none")))
}

pub(super) async fn remote_guard(
    State(expected): State<Arc<str>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    if !valid_remote_origin(&req) {
        return json_err(StatusCode::FORBIDDEN, "forbidden host or origin");
    }
    let mut credentials = req.headers().get_all(header::AUTHORIZATION).iter();
    let authorized = credentials
        .next()
        .is_some_and(|value| bool::from(value.as_bytes().ct_eq(expected.as_bytes())))
        && credentials.next().is_none();
    if !authorized {
        return (
            StatusCode::UNAUTHORIZED,
            [(
                header::WWW_AUTHENTICATE,
                r#"Basic realm="Nifty", charset="UTF-8""#,
            )],
        )
            .into_response();
    }
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{ApiState, ControlListener};
    use crate::{Config, EventBus};
    use tokio_util::sync::CancellationToken;

    #[test]
    fn password_is_private_persistent_and_never_silently_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested/app.toml.admin-password");
        let password = load_or_create(&path).unwrap();
        assert_eq!(password.len(), 32);
        assert_eq!(load_or_create(&path).unwrap(), password);
        assert_ne!(load_or_create(&dir.path().join("other")).unwrap(), password);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(path.metadata().unwrap().permissions().mode() & 0o777, 0o600);
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(load_or_create(&path).is_err());
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        fs::write(&path, "").unwrap();
        assert!(load_or_create(&path).is_err());
        assert_eq!(fs::read(&path).unwrap().len(), 0);
    }

    #[tokio::test]
    async fn wildcard_requires_credentials_for_ui_api_and_events() {
        assert_eq!(Config::default().api_bind, "0.0.0.0:17890");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("app.toml");
        let password_path = dir.path().join("app.toml.admin-password");
        drop(ControlListener::bind("127.0.0.1:0", &path).await.unwrap());
        assert!(!password_path.exists());
        let listener = ControlListener::bind("0.0.0.0:0", &path).await.unwrap();
        let addr = listener.listener.local_addr().unwrap();
        assert!(addr.ip().is_unspecified());
        let password = fs::read_to_string(&password_path).unwrap();
        let password = password.trim();
        let state = Arc::new(ApiState::new(
            EventBus::new(),
            path.clone(),
            None,
            None,
            false,
        ));
        let cancel = CancellationToken::new();
        let task = tokio::spawn(listener.serve(state, cancel.clone()));
        let url = format!("http://127.0.0.1:{}", addr.port());
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        for route in [
            "/",
            "/api/tasks",
            "/api/events",
            "/api/providers",
            "/api/config",
        ] {
            let response = client.get(format!("{url}{route}")).send().await.unwrap();
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert!(
                response.headers()[header::WWW_AUTHENTICATE]
                    .to_str()
                    .unwrap()
                    .starts_with("Basic ")
            );
        }
        let config = format!("{url}/api/config");
        let response = client
            .post(&config)
            .basic_auth("admin", Some("wrong"))
            .json(&serde_json::json!({}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert!(!path.exists());
        let host = "192.168.1.2:17890";
        for (host, origin, site) in [
            (host, "http://192.168.1.3:17890", "same-origin"),
            (host, "http://192.168.1.2:9090", "same-origin"),
            ("evil.example", "http://evil.example", "same-origin"),
            (host, "http://192.168.1.2:17890", "cross-site"),
        ] {
            let response = client
                .get(&config)
                .basic_auth("admin", Some(password))
                .header(header::HOST, host)
                .header(header::ORIGIN, origin)
                .header("sec-fetch-site", site)
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
        for route in ["/", "/api/config", "/api/events"] {
            let response = client
                .get(format!("{url}{route}"))
                .basic_auth("admin", Some(password))
                .header(header::HOST, host)
                .header(header::ORIGIN, format!("http://{host}"))
                .send()
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            if route == "/api/events" {
                assert!(
                    response.headers()[header::CONTENT_TYPE]
                        .to_str()
                        .unwrap()
                        .starts_with("text/event-stream")
                );
            } else {
                assert!(!response.text().await.unwrap().contains(password));
            }
        }
        cancel.cancel();
        task.await.unwrap().unwrap();
    }
}
