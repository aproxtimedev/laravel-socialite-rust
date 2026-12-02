//! Slack, mirror dari `Two\SlackProvider` dan `Two\SlackOpenIdProvider`.
//!
//! Slack biasa memakai `user_scope` (bukan `scope`) untuk scope user,
//! dan respons tokennya dibungkus di `authed_user` — keduanya persis
//! seperti upstream. `asBotUser()` mengganti ke `scope` biasa.

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde_json::Value;

use crate::error::Error;
use crate::two::{
    Provider, ProviderConfig, TokenResponse, default_code_fields, parse_token_response,
    post_token_form,
};
use crate::user::{User, nested_string, string};

/// Scope dikirim sebagai `user_scope` (default) atau `scope` (bot).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScopeKey {
    UserScope,
    Scope,
}

/// Driver login Slack (identity API).
#[derive(Debug, Clone)]
pub struct SlackProvider {
    config: ProviderConfig,
    scope_key: ScopeKey,
}

impl SlackProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            config: ProviderConfig::new(client_id, client_secret, redirect_url),
            scope_key: ScopeKey::UserScope,
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`).
    pub fn from_config(config: ProviderConfig) -> Self {
        Self {
            config,
            scope_key: ScopeKey::UserScope,
        }
    }

    /// Login sebagai bot user: scope dikirim sebagai `scope`, bukan
    /// `user_scope` (upstream: `asBotUser()`).
    pub fn as_bot_user(&mut self) -> &mut Self {
        self.scope_key = ScopeKey::Scope;
        self
    }
}

impl Provider for SlackProvider {
    fn name(&self) -> &str {
        "slack"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://slack.com/oauth/v2/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://slack.com/api/oauth.v2.access".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &[
            "identity.basic",
            "identity.email",
            "identity.team",
            "identity.avatar",
        ]
    }

    fn code_fields(
        &self,
        state: Option<&str>,
        code_challenge: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut fields = default_code_fields(self, state, code_challenge);
        if self.scope_key == ScopeKey::UserScope {
            // Scope user dipindah dari `scope` ke `user_scope`.
            for (key, value) in fields.iter_mut() {
                if key == "scope" {
                    *value = String::new();
                }
            }
            fields.push((
                "user_scope".to_owned(),
                self.effective_scopes().join(self.scope_separator()),
            ));
        }
        fields
    }

    fn exchange_code(
        &self,
        code: &str,
        code_verifier: Option<&str>,
    ) -> Pin<Box<dyn Future<Output = Result<TokenResponse, Error>> + Send + '_>> {
        let config = self.config();
        let mut fields = vec![
            ("grant_type".to_owned(), "authorization_code".to_owned()),
            ("client_id".to_owned(), config.client_id.clone()),
            ("client_secret".to_owned(), config.client_secret.clone()),
            ("code".to_owned(), code.to_owned()),
            ("redirect_uri".to_owned(), config.redirect_url.clone()),
        ];
        if let Some(verifier) = code_verifier {
            fields.push(("code_verifier".to_owned(), verifier.to_owned()));
        }
        let token_url = self.token_url();
        let token_auth = self.token_auth();
        let client_id = config.client_id.clone();
        let client_secret = config.client_secret.clone();
        let user_scope = self.scope_key == ScopeKey::UserScope;
        Box::pin(async move {
            let raw =
                post_token_form(&token_url, fields, token_auth, &client_id, &client_secret).await?;
            // Mode user_scope: token ada di dalam `authed_user`.
            let raw = if user_scope {
                raw.get("authed_user").cloned().unwrap_or(raw)
            } else {
                raw
            };
            parse_token_response(raw)
        })
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        Box::pin(async move {
            let user: Value = client::get("https://slack.com/api/users.identity")
                .header("Authorization", format!("Bearer {token}"))
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(nested_string(&raw, "user.id").unwrap_or_default());
        user.name = nested_string(&raw, "user.name");
        user.email = nested_string(&raw, "user.email");
        user.avatar = nested_string(&raw, "user.image_512");
        if let Some(team) = nested_string(&raw, "team.id") {
            user.attributes
                .insert("organization_id".to_owned(), Value::String(team));
        }
        user.raw = raw;
        user
    }
}

/// Driver login Slack via OpenID Connect.
#[derive(Debug, Clone)]
pub struct SlackOpenIdProvider {
    config: ProviderConfig,
}

impl SlackOpenIdProvider {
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

impl Provider for SlackOpenIdProvider {
    fn name(&self) -> &str {
        "slack-openid"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://slack.com/openid/connect/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://slack.com/api/openid.connect.token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["openid", "email", "profile"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        Box::pin(async move {
            let user: Value = client::get("https://slack.com/api/openid.connect.userInfo")
                .header("Authorization", format!("Bearer {token}"))
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string(&raw, "sub").unwrap_or_default());
        user.name = string(&raw, "name");
        user.email = string(&raw, "email");
        user.avatar = string(&raw, "picture");
        if let Some(team) = string(&raw, "https://slack.com/team_id") {
            user.attributes
                .insert("organization_id".to_owned(), Value::String(team));
        }
        user.raw = raw;
        user
    }
}
