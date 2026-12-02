//! Bitbucket, mirror dari `Two\BitbucketProvider`.
//!
//! Tukar kode memakai HTTP Basic auth (bukan client secret di form),
//! seperti `getAccessToken()` di upstream. Email hanya diambil dari
//! `/user/emails` bila scope `email` diminta.

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;
use crate::two::{Provider, ProviderConfig, TokenAuth};
use crate::user::{User, nested_string, string};

/// Driver login Bitbucket.
#[derive(Debug, Clone)]
pub struct BitbucketProvider {
    config: ProviderConfig,
}

impl BitbucketProvider {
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

impl Provider for BitbucketProvider {
    fn name(&self) -> &str {
        "bitbucket"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://bitbucket.org/site/oauth2/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://bitbucket.org/site/oauth2/access_token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["email"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn token_auth(&self) -> TokenAuth {
        TokenAuth::BasicAuth
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        let fetch_email = self.effective_scopes().iter().any(|scope| scope == "email");
        Box::pin(async move {
            let mut user: Value = client::get("https://api.bitbucket.org/2.0/user")
                .token(&token)
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            if fetch_email {
                user["email"] = fetch_primary_confirmed_email(&token)
                    .await
                    .map(Value::String)
                    .unwrap_or(Value::Null);
            }
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string(&raw, "uuid").unwrap_or_default());
        user.nickname = string(&raw, "username");
        user.name = string(&raw, "display_name");
        user.email = string(&raw, "email");
        if user.email.is_some() {
            user.email_verified = Some(true);
        }
        user.avatar = nested_string(&raw, "links.avatar.href");
        user.raw = raw;
        user
    }
}

#[derive(Deserialize)]
struct BitbucketEmail {
    #[serde(rename = "type")]
    kind: String,
    email: String,
    is_primary: bool,
    is_confirmed: bool,
}

#[derive(Deserialize)]
struct BitbucketEmails {
    values: Vec<BitbucketEmail>,
}

/// Email utama yang terkonfirmasi, atau `None` bila tidak ada / gagal.
async fn fetch_primary_confirmed_email(token: &str) -> Option<String> {
    let emails: BitbucketEmails = client::get("https://api.bitbucket.org/2.0/user/emails")
        .token(token)
        .accept_json()
        .ensure_successful()
        .await
        .ok()?
        .json()
        .ok()?;
    emails
        .values
        .into_iter()
        .find(|email| email.kind == "email" && email.is_primary && email.is_confirmed)
        .map(|email| email.email)
}
