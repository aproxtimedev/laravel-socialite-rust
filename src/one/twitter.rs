//! Twitter OAuth1, mirror dari `One\TwitterProvider`.
//!
//! Alur upstream: `redirect()` menyimpan kredensial sementara di session
//! lalu redirect ke authorize URL; `user()` menukar `oauth_verifier`
//! menjadi kredensial token lalu mengambil profil dari
//! `verify_credentials.json`. Di sini session diganti parameter eksplisit
//! (lihat [`TwitterOneProvider::redirect`] dan
//! [`TwitterOneProvider::user`]).

use serde_json::Value;

use crate::error::Error;
use crate::one::{OAuth1, OAuth1Config, TemporaryCredentials, TokenCredentials};
use crate::two::ProviderConfig;
use crate::user::{User, string};

/// Hasil `redirect()`: URL authorize + kredensial sementara yang harus
/// disimpan aplikasi (mis. di session) sampai callback datang.
#[derive(Debug, Clone)]
pub struct OAuth1Redirect {
    /// URL authorize Twitter.
    pub url: String,
    /// Kredensial sementara untuk ditukar saat callback.
    pub temporary: TemporaryCredentials,
}

/// Driver login Twitter via OAuth1.
#[derive(Debug, Clone)]
pub struct TwitterOneProvider {
    oauth: OAuth1,
    /// Scope aplikasi, bila ada (upstream: `scope()`).
    pub scope: Option<String>,
}

impl TwitterOneProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        consumer_key: impl Into<String>,
        consumer_secret: impl Into<String>,
        callback_url: impl Into<String>,
    ) -> Self {
        Self {
            oauth: OAuth1::new(
                OAuth1Config::new(consumer_key, consumer_secret, callback_url),
                "https://api.twitter.com/oauth/request_token",
                "https://api.twitter.com/oauth/authorize",
                "https://api.twitter.com/oauth/access_token",
                "https://api.twitter.com/1.1/account/verify_credentials.json",
            ),
            scope: None,
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`:
    /// `client_id` → consumer key, dst).
    pub fn from_config(config: ProviderConfig) -> Self {
        Self::new(config.client_id, config.client_secret, config.redirect_url)
    }

    /// Atur scope aplikasi (upstream: `scope()`).
    pub fn scope(&mut self, scope: impl Into<String>) -> &mut Self {
        self.scope = Some(scope.into());
        self
    }

    /// Langkah 1+2 OAuth1: minta kredensial sementara, kembalikan URL
    /// authorize + kredensialnya. Aplikasi menyimpan `temporary` di
    /// session, lalu redirect pengguna ke `url`.
    pub async fn redirect(&self) -> Result<OAuth1Redirect, Error> {
        let temporary = self.oauth.temporary_credentials().await?;
        let url = self.oauth.authorization_url(&temporary);
        Ok(OAuth1Redirect { url, temporary })
    }

    /// Langkah 3 OAuth1: tukar kredensial sementara + `oauth_verifier`
    /// menjadi pengguna. `oauth_token` callback harus sama dengan token
    /// sementara yang disimpan.
    pub async fn user(
        &self,
        temporary: &TemporaryCredentials,
        oauth_token: &str,
        verifier: &str,
    ) -> Result<User, Error> {
        if oauth_token.is_empty() || verifier.is_empty() {
            return Err(Error::MissingVerifier);
        }
        if oauth_token != temporary.token {
            return Err(Error::MissingTemporaryCredentials);
        }
        let token = self.oauth.token_credentials(temporary, verifier).await?;
        self.user_from_token_credentials(&token).await
    }

    /// Ambil pengguna dari kredensial token yang sudah dikenal
    /// (upstream: `userFromTokenAndSecret()`).
    pub async fn user_from_token_and_secret(
        &self,
        token: &str,
        secret: &str,
    ) -> Result<User, Error> {
        self.user_from_token_credentials(&TokenCredentials {
            token: token.to_owned(),
            secret: secret.to_owned(),
        })
        .await
    }

    async fn user_from_token_credentials(&self, token: &TokenCredentials) -> Result<User, Error> {
        let raw = self
            .oauth
            .user_details(token, &[("include_email".to_owned(), "true".to_owned())])
            .await?;
        let mut user = self.map_user(raw);
        user.token = Some(token.token.clone());
        user.token_secret = Some(token.secret.clone());
        Ok(user)
    }

    /// Petakan respons `verify_credentials` menjadi [`User`].
    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string(&raw, "id_str").unwrap_or_default());
        user.nickname = string(&raw, "screen_name");
        user.name = string(&raw, "name");
        user.email = string(&raw, "email");
        if user.email.is_some() {
            user.email_verified = Some(true);
        }
        user.avatar = string(&raw, "profile_image_url_https");
        if let Some(avatar) = user.avatar.clone() {
            user.attributes.insert(
                "avatar_original".to_owned(),
                Value::String(avatar.replace("_normal", "")),
            );
        }
        if let Some(location) = string(&raw, "location") {
            user.attributes
                .insert("location".to_owned(), Value::String(location));
        }
        if let Some(description) = string(&raw, "description") {
            user.attributes
                .insert("description".to_owned(), Value::String(description));
        }
        user.raw = raw;
        user
    }
}
