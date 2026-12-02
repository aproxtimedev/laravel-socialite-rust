//! Google, mirror dari `Two\GoogleProvider`.
//!
//! Google mengembalikan profil dari userinfo endpoint, kecuali bila token
//! berupa JWT (ID token) — saat itu klaim diverifikasi terhadap JWKS
//! Google, seperti `getUserFromJwtToken()` di upstream.

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde_json::Value;

use crate::error::Error;
use crate::jwt::verify_rs256_token;
use crate::two::{Provider, ProviderConfig};
use crate::user::{User, boolean, string, string_or_number};

/// Driver login Google.
#[derive(Debug, Clone)]
pub struct GoogleProvider {
    config: ProviderConfig,
}

impl GoogleProvider {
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

impl Provider for GoogleProvider {
    fn name(&self) -> &str {
        "google"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://accounts.google.com/o/oauth2/auth".to_owned()
    }

    fn token_url(&self) -> String {
        "https://www.googleapis.com/oauth2/v4/token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["openid", "profile", "email"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn supports_id_token(&self) -> bool {
        true
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        // Jalur `id_token_only` (verifier mobile): access token
        // (`ya29...`) bukan JWT — jalurnya userinfo, yang tidak
        // mengecek audience. Terima hanya JWT.
        if self.config.id_token_only && !is_jwt_token(token) {
            return Box::pin(async {
                Err(Error::provider(
                    "token bukan ID token (JWT); access token ditolak",
                ))
            });
        }
        let token = token.to_owned();
        let audiences = self.config.audiences();
        Box::pin(async move {
            if is_jwt_token(&token) {
                return verify_rs256_token(
                    &token,
                    "https://www.googleapis.com/oauth2/v3/certs",
                    // Google menerbitkan `iss` dengan dan tanpa `https://`.
                    &["https://accounts.google.com", "accounts.google.com"],
                    &audiences,
                )
                .await;
            }
            let user: Value = client::get("https://www.googleapis.com/oauth2/v3/userinfo")
                .query([("prettyPrint", "false")])
                .token(&token)
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(user)
        })
    }

    fn map_user(&self, mut raw: Value) -> User {
        // Upstream menambahkan tiga field ini ke raw sebelum mapping.
        if let Some(sub) = string_or_number(&raw, "sub") {
            raw["id"] = Value::String(sub);
        }
        if let Some(verified) = boolean(&raw, "email_verified") {
            raw["verified_email"] = Value::Bool(verified);
        }
        if let Some(profile) = string(&raw, "profile") {
            raw["link"] = Value::String(profile);
        }
        let mut user = User::new(string_or_number(&raw, "sub").unwrap_or_default());
        user.nickname = string(&raw, "nickname");
        user.name = string(&raw, "name");
        user.email = string(&raw, "email");
        user.email_verified = boolean(&raw, "email_verified");
        user.avatar = string(&raw, "picture");
        if let Some(avatar) = user.avatar.clone() {
            user.attributes
                .insert("avatar_original".to_owned(), Value::String(avatar));
        }
        if let Some(link) = string(&raw, "link") {
            user.attributes
                .insert("link".to_owned(), Value::String(link));
        }
        user.raw = raw;
        user
    }
}

/// Apakah token ini JWT (ID token), seperti `isJwtToken()` di upstream.
fn is_jwt_token(token: &str) -> bool {
    token.split('.').count() == 3 && token.len() > 100
}
