//! GitLab, mirror dari `Two\GitlabProvider`.
//!
//! Host bisa diubah untuk self-hosted GitLab (upstream: `setHost()`),
//! default `https://gitlab.com`. Profil diambil dari `/api/v3/user`
//! persis seperti upstream (bukan `/api/v4`).

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde_json::Value;

use crate::error::Error;
use crate::two::{Provider, ProviderConfig};
use crate::user::{User, string, string_or_number};

/// Driver login GitLab.
#[derive(Debug, Clone)]
pub struct GitlabProvider {
    config: ProviderConfig,
    /// Host GitLab, default `https://gitlab.com`.
    pub host: String,
}

impl GitlabProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            config: ProviderConfig::new(client_id, client_secret, redirect_url),
            host: "https://gitlab.com".to_owned(),
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`).
    pub fn from_config(config: ProviderConfig) -> Self {
        Self {
            config,
            host: "https://gitlab.com".to_owned(),
        }
    }

    /// Ganti host GitLab (self-hosted). String kosong diabaikan,
    /// seperti `setHost()` di upstream.
    pub fn set_host(&mut self, host: impl Into<String>) -> &mut Self {
        let host = host.into();
        if !host.is_empty() {
            self.host = host.trim_end_matches('/').to_owned();
        }
        self
    }
}

impl Provider for GitlabProvider {
    fn name(&self) -> &str {
        "gitlab"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        format!("{}/oauth/authorize", self.host)
    }

    fn token_url(&self) -> String {
        format!("{}/oauth/token", self.host)
    }

    fn default_scopes(&self) -> &[&str] {
        &["read_user"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        let host = self.host.clone();
        Box::pin(async move {
            let user: Value = client::get(format!("{host}/api/v3/user"))
                .query([("access_token", token)])
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string_or_number(&raw, "id").unwrap_or_default());
        user.nickname = string(&raw, "username");
        user.name = string(&raw, "name");
        user.email = string(&raw, "email");
        user.avatar = string(&raw, "avatar_url");
        user.raw = raw;
        user
    }
}
