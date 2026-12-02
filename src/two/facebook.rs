//! Facebook, mirror dari `Two\FacebookProvider`.
//!
//! Dua jalur seperti upstream: bila token berupa JWT OIDC (punya `kid`),
//! klaim diverifikasi terhadap JWKS Facebook + nonce dicek; kalau bukan,
//! profil diambil dari Graph API dengan `appsecret_proof` (HMAC-SHA256
//! dari token dengan client secret).

use std::future::Future;
use std::pin::Pin;

use hmac::{Hmac, KeyInit, Mac};
use laravel::http::client;
use serde_json::Value;
use sha2::Sha256;

use crate::error::Error;
use crate::jwt::{decode_json_part, verify_rs256_token};
use crate::two::{Provider, ProviderConfig};
use crate::user::{User, nested_string, string};

/// Driver login Facebook.
#[derive(Debug, Clone)]
pub struct FacebookProvider {
    config: ProviderConfig,
    /// Versi Graph API, default `v23.0` seperti upstream.
    pub version: String,
    /// Field yang diminta dari `/me`, default seperti upstream.
    pub fields: Vec<String>,
    /// Nonce yang diharapkan di ID token OIDC (diatur lewat `with_nonce`).
    pub expected_nonce: Option<String>,
}

impl FacebookProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            config: ProviderConfig::new(client_id, client_secret, redirect_url),
            version: "v23.0".to_owned(),
            fields: [
                "name",
                "email",
                "gender",
                "verified",
                "link",
                "picture.width(1920)",
            ]
            .iter()
            .map(|field| (*field).to_owned())
            .collect(),
            expected_nonce: None,
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`).
    pub fn from_config(config: ProviderConfig) -> Self {
        let mut provider = Self::new("", "", "");
        provider.config = config;
        provider
    }

    /// URL dasar Graph API.
    fn graph_url(&self) -> String {
        "https://graph.facebook.com".to_owned()
    }

    /// Nonce yang diharapkan di ID token OIDC (upstream: `withNonce()`).
    /// Dipakai `user_from_token` saat token berupa JWT.
    pub fn with_nonce(&mut self, nonce: impl Into<String>) -> &mut Self {
        self.expected_nonce = Some(nonce.into());
        self
    }
}

impl Provider for FacebookProvider {
    fn name(&self) -> &str {
        "facebook"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        format!("https://www.facebook.com/{}/dialog/oauth", self.version)
    }

    fn token_url(&self) -> String {
        format!("{}/{}/oauth/access_token", self.graph_url(), self.version)
    }

    fn default_scopes(&self) -> &[&str] {
        &["email"]
    }

    fn supports_id_token(&self) -> bool {
        true
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        // Jalur `id_token_only` (verifier mobile): access token
        // Facebook tanpa `kid` jalurnya Graph — tanpa client secret
        // tidak ada appsecret_proof, jadi token aplikasi lain pun
        // lolos. Terima hanya ID token (JWT dengan `kid`).
        if self.config.id_token_only && !has_kid(token) {
            return Box::pin(async {
                Err(Error::provider(
                    "token bukan ID token (JWT); access token ditolak",
                ))
            });
        }
        let token = token.to_owned();
        let audiences = self.config.audiences();
        let client_secret = self.config.client_secret.clone();
        let graph_url = self.graph_url();
        let version = self.version.clone();
        let fields = self.fields.join(",");
        let expected_nonce = self.expected_nonce.clone();
        Box::pin(async move {
            if has_kid(&token) {
                return user_from_oidc_token(&token, &audiences, expected_nonce.as_deref()).await;
            }
            let mut query = vec![
                ("access_token".to_owned(), token.clone()),
                ("fields".to_owned(), fields),
            ];
            if !client_secret.is_empty() {
                query.push((
                    "appsecret_proof".to_owned(),
                    appsecret_proof(&token, &client_secret),
                ));
            }
            let user: Value = client::get(format!("{graph_url}/{version}/me"))
                .query(query)
                .header("Accept", "application/json")
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(crate::user::string_or_number(&raw, "id").unwrap_or_default());
        user.name = string(&raw, "name");
        user.email = string(&raw, "email");
        if user.email.is_some() {
            // Graph mengembalikan email hanya bila terverifikasi.
            user.email_verified = Some(true);
        }
        user.avatar = nested_string(&raw, "picture.data.url");
        if let Some(avatar) = user.avatar.clone() {
            user.attributes
                .insert("avatar_original".to_owned(), Value::String(avatar));
        }
        if let Some(link) = string(&raw, "link") {
            user.attributes
                .insert("profileUrl".to_owned(), Value::String(link));
        }
        user.raw = raw;
        user
    }
}

/// Apakah token ini JWT dengan `kid` di header (jalur OIDC upstream).
fn has_kid(token: &str) -> bool {
    let Some(header) = token.split('.').next() else {
        return false;
    };
    decode_json_part(header)
        .ok()
        .and_then(|json| json.get("kid").and_then(Value::as_str).map(str::to_owned))
        .is_some()
}

/// Profil dari ID token OIDC: verifikasi JWKS, `aud`, `iss`, lalu nonce.
async fn user_from_oidc_token(
    token: &str,
    audiences: &[&str],
    expected_nonce: Option<&str>,
) -> Result<Value, Error> {
    let mut claims = verify_rs256_token(
        token,
        "https://limited.facebook.com/.well-known/oauth/openid/jwks/",
        &["https://www.facebook.com"],
        audiences,
    )
    .await?;
    let Some(expected) = expected_nonce else {
        return Err(Error::provider("ID token Facebook butuh nonce"));
    };
    if claims.get("nonce").and_then(Value::as_str) != Some(expected) {
        return Err(Error::provider("ID token Facebook nonce-nya salah"));
    }
    if let Some(sub) = claims.get("sub").cloned() {
        claims["id"] = sub;
    }
    if let Some(given) = claims.get("given_name").cloned() {
        claims["first_name"] = given;
    }
    if let Some(family) = claims.get("family_name").cloned() {
        claims["last_name"] = family;
    }
    Ok(claims)
}

/// `appsecret_proof` upstream: HMAC-SHA256(token, client_secret) hex.
fn appsecret_proof(token: &str, client_secret: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(client_secret.as_bytes())
        .expect("HMAC menerima kunci sepanjang apa pun");
    mac.update(token.as_bytes());
    hex::encode(mac.finalize().into_bytes())
}
