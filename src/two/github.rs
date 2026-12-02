//! GitHub, mirror dari `Two\GithubProvider`.
//!
//! Email hanya diambil dari `/user/emails` bila scope `user:email`
//! diminta, dan hanya yang `primary` + `verified` — sama seperti upstream.

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::two::{Provider, ProviderConfig};
use crate::user::{User, string, string_or_number};

/// Driver login GitHub.
#[derive(Debug, Clone)]
pub struct GithubProvider {
    config: ProviderConfig,
}

impl GithubProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            config: ProviderConfig::new(client_id, client_secret, redirect_url),
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`).
    pub fn from_config(config: ProviderConfig) -> Self {
        Self { config }
    }
}

impl Provider for GithubProvider {
    fn name(&self) -> &str {
        "github"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://github.com/login/oauth/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://github.com/login/oauth/access_token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["user:email"]
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        let fetch_email = self
            .effective_scopes()
            .iter()
            .any(|scope| scope == "user:email");
        Box::pin(async move {
            let mut user: Value = client::get("https://api.github.com/user")
                .header("Accept", "application/vnd.github.v3+json")
                .header("Authorization", format!("token {token}"))
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            if fetch_email {
                user["email"] = fetch_primary_verified_email(&token)
                    .await
                    .map(Value::String)
                    .unwrap_or(Value::Null);
            }
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string_or_number(&raw, "id").unwrap_or_default());
        user.nickname = string(&raw, "login");
        user.name = string(&raw, "name");
        user.email = string(&raw, "email");
        // Email dari /user/emails sudah pasti primary + verified.
        if user.email.is_some() {
            user.email_verified = Some(true);
        }
        user.avatar = string(&raw, "avatar_url");
        if let Some(node_id) = string(&raw, "node_id") {
            user.attributes
                .insert("nodeId".to_owned(), Value::String(node_id));
        }
        user.raw = raw;
        user
    }
}

#[derive(Deserialize)]
struct GithubEmail {
    email: String,
    primary: bool,
    verified: bool,
}

/// Email utama yang terverifikasi, atau `None` bila tidak ada / gagal.
async fn fetch_primary_verified_email(token: &str) -> Option<String> {
    let emails: Vec<GithubEmail> = client::get("https://api.github.com/user/emails")
        .header("Accept", "application/vnd.github.v3+json")
        .header("Authorization", format!("token {token}"))
        .accept_json()
        .ensure_successful()
        .await
        .ok()?
        .json()
        .ok()?;
    emails
        .into_iter()
        .find(|email| email.primary && email.verified)
        .map(|email| email.email)
}
