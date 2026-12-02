//! Twitch, mirror dari `Two\TwitchProvider`.
//!
//! Profil diambil dari `/helix/users` (respons dibungkus `data[0]`).
//! `scope` di respons token bisa berupa string atau array — keduanya
//! ditangani parser token response.

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde_json::Value;

use crate::error::Error;
use crate::two::{Provider, ProviderConfig};
use crate::user::{User, string, string_or_number};

/// Driver login Twitch.
#[derive(Debug, Clone)]
pub struct TwitchProvider {
    config: ProviderConfig,
}

impl TwitchProvider {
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

impl Provider for TwitchProvider {
    fn name(&self) -> &str {
        "twitch"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://id.twitch.tv/oauth2/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://id.twitch.tv/oauth2/token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["user:read:email"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        let client_id = self.config.client_id.clone();
        Box::pin(async move {
            let user: Value = client::get("https://api.twitch.tv/helix/users")
                .header("Accept", "application/json")
                .header("Authorization", format!("Bearer {token}"))
                .header("Client-ID", client_id)
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        // Respons dibungkus `data[0]`, seperti `mapUserToObject` upstream.
        let raw = raw
            .get("data")
            .and_then(Value::as_array)
            .and_then(|data| data.first().cloned())
            .unwrap_or(raw);
        let mut user = User::new(string_or_number(&raw, "id").unwrap_or_default());
        user.nickname = string(&raw, "display_name");
        user.name = string(&raw, "display_name");
        user.email = string(&raw, "email");
        user.avatar = string(&raw, "profile_image_url");
        user.raw = raw;
        user
    }
}
