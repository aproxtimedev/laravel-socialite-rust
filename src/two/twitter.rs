//! Twitter (OAuth2) dan X, mirror dari `Two\TwitterProvider` dan
//! `Two\XProvider`.
//!
//! Keduanya memakai PKCE secara default dan tukar kode dengan HTTP Basic
//! auth. Saat stateless, field `state` di authorize URL diisi `"state"`
//! — perilaku aneh upstream yang dipertahankan supaya URL-nya identik.

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde_json::Value;

use crate::error::Error;
use crate::two::{
    Provider, ProviderConfig, TokenAuth, default_code_fields, parse_token_response, post_token_form,
};
use crate::user::{User, string, string_or_number};

/// Driver login Twitter (OAuth2, `twitter.com`).
#[derive(Debug, Clone)]
pub struct TwitterProvider {
    config: ProviderConfig,
}

impl TwitterProvider {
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

impl Provider for TwitterProvider {
    fn name(&self) -> &str {
        "twitter-oauth-2"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://twitter.com/i/oauth2/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://api.twitter.com/2/oauth2/token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["users.read", "users.email", "tweet.read"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn default_pkce(&self) -> bool {
        true
    }

    fn token_auth(&self) -> TokenAuth {
        TokenAuth::BasicAuth
    }

    fn code_fields(
        &self,
        state: Option<&str>,
        code_challenge: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut fields = default_code_fields(self, state, code_challenge);
        if self.is_stateless() {
            // Upstream mengisi state `"state"` saat stateless.
            fields.push(("state".to_owned(), "state".to_owned()));
        }
        fields
    }

    fn refresh_token(
        &self,
        refresh_token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<crate::token::Token, Error>> + Send + '_>> {
        // Upstream: Basic auth + `client_id` di form, tanpa secret.
        let token_url = self.token_url();
        let client_id = self.config().client_id.clone();
        let client_secret = self.config().client_secret.clone();
        let refresh_token = refresh_token.to_owned();
        Box::pin(async move {
            refresh_with_basic_auth(&token_url, &client_id, &client_secret, &refresh_token).await
        })
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        Box::pin(async move {
            let response: Value = client::get("https://api.twitter.com/2/users/me")
                .header("Authorization", format!("Bearer {token}"))
                .query([("user.fields", "profile_image_url,confirmed_email")])
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(response.get("data").cloned().unwrap_or(Value::Null))
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string_or_number(&raw, "id").unwrap_or_default());
        user.email = string(&raw, "confirmed_email");
        user.nickname = string(&raw, "username");
        user.name = string(&raw, "name");
        user.avatar = string(&raw, "profile_image_url");
        user.raw = raw;
        user
    }
}

/// Driver login X (`x.com`), sama seperti Twitter OAuth2 dengan host
/// yang berbeda. Upstream: `XProvider extends TwitterProvider`.
#[derive(Debug, Clone)]
pub struct XProvider {
    inner: TwitterProvider,
}

impl XProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            inner: TwitterProvider::new(client_id, client_secret, redirect_url),
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`).
    pub fn from_config(config: ProviderConfig) -> Self {
        Self {
            inner: TwitterProvider::from_config(config),
        }
    }
}

impl Provider for XProvider {
    fn name(&self) -> &str {
        "x"
    }

    fn config(&self) -> &ProviderConfig {
        self.inner.config()
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        self.inner.config_mut()
    }

    fn auth_url(&self) -> String {
        "https://x.com/i/oauth2/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://api.x.com/2/oauth2/token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        self.inner.default_scopes()
    }

    fn scope_separator(&self) -> &str {
        self.inner.scope_separator()
    }

    fn default_pkce(&self) -> bool {
        true
    }

    fn token_auth(&self) -> TokenAuth {
        TokenAuth::BasicAuth
    }

    fn refresh_token(
        &self,
        refresh_token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<crate::token::Token, Error>> + Send + '_>> {
        let token_url = self.token_url();
        let client_id = self.config().client_id.clone();
        let client_secret = self.config().client_secret.clone();
        let refresh_token = refresh_token.to_owned();
        Box::pin(async move {
            refresh_with_basic_auth(&token_url, &client_id, &client_secret, &refresh_token).await
        })
    }

    fn code_fields(
        &self,
        state: Option<&str>,
        code_challenge: Option<&str>,
    ) -> Vec<(String, String)> {
        self.inner.code_fields(state, code_challenge)
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        Box::pin(async move {
            let response: Value = client::get("https://api.x.com/2/users/me")
                .header("Authorization", format!("Bearer {token}"))
                .query([("user.fields", "profile_image_url,confirmed_email")])
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(response.get("data").cloned().unwrap_or(Value::Null))
        })
    }

    fn map_user(&self, raw: Value) -> User {
        self.inner.map_user(raw)
    }
}

/// Refresh token Twitter/X: Basic auth + `client_id` di form, tanpa
/// secret — sama seperti `getRefreshTokenResponse()` di upstream.
async fn refresh_with_basic_auth(
    token_url: &str,
    client_id: &str,
    client_secret: &str,
    refresh_token: &str,
) -> Result<crate::token::Token, Error> {
    let fields = vec![
        ("grant_type".to_owned(), "refresh_token".to_owned()),
        ("refresh_token".to_owned(), refresh_token.to_owned()),
        ("client_id".to_owned(), client_id.to_owned()),
    ];
    let raw = post_token_form(
        token_url,
        fields,
        TokenAuth::BasicAuth,
        client_id,
        client_secret,
    )
    .await?;
    let response = parse_token_response(raw)?;
    Ok(crate::token::Token::new(
        response.access_token,
        response
            .refresh_token
            .or_else(|| Some(refresh_token.to_owned())),
        response.expires_in,
        response.approved_scopes,
    ))
}
