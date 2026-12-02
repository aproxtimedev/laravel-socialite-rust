//! Apple (Sign in with Apple).
//!
//! Apple TIDAK ada di upstream Socialite core, tapi crate ini wajib
//! menyertakannya karena aplikasi membutuhkannya.
//!
//! - Authorize URL memakai `response_mode=form_post` (wajib saat scope
//!   meminta `name`/`email`), jadi callback datang sebagai POST form.
//! - Apple tidak mendukung PKCE dan tidak punya userinfo endpoint:
//!   identitas pengguna ada di klaim `id_token` dari token endpoint.
//! - Client secret bukan secret statis, melainkan JWT ES256 yang dibuat
//!   dari file `.p8`: header `kid` = Key ID, klaim `iss` = Team ID,
//!   `sub` = client ID, `aud` = `https://appleid.apple.com`, `exp`
//!   maksimal 6 bulan dari `iat`; disimpan di `APPLE_CLIENT_SECRET`.
//! - Nama pengguna hanya ada di field `user` JSON pada callback login
//!   pertama; email untuk link akun hanya dari `id_token` yang
//!   terverifikasi, tidak pernah dari field `user`.
//!
//! Dua jalur dibedakan: token yang datang langsung dari token endpoint
//! lewat TLS cukup dicek `iss`/`aud`/`exp`-nya, sementara ID token yang
//! diterima dari client (mis. aplikasi mobile) harus diverifikasi
//! signature-nya terhadap JWKS Apple.

use std::future::Future;
use std::pin::Pin;

use serde_json::Value;

use crate::error::Error;
use crate::jwt::{check_claims, decode_json_part, verify_rs256_token};
use crate::two::{Provider, ProviderConfig, TokenResponse, default_code_fields};
use crate::user::{User, boolean, string};

/// Driver login Apple.
#[derive(Debug, Clone)]
pub struct AppleProvider {
    config: ProviderConfig,
}

impl AppleProvider {
    /// Driver baru dari tiga kunci wajib. `client_secret` di sini adalah
    /// JWT ES256 dari script `apple_client_secret.py`, bukan secret statis.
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

    /// Alur callback web Apple secara lengkap: tukar kode, baca klaim
    /// `id_token`, dan ambil nama dari field `user` JSON login pertama.
    /// `first_login_user` adalah isi mentah field `user` dari POST
    /// callback Apple (`None` bila bukan login pertama).
    pub fn user_from_apple_callback(
        &self,
        code: &str,
        state: Option<&str>,
        expected_state: Option<&str>,
        first_login_user: Option<&str>,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
        let code = code.to_owned();
        let state = state.map(str::to_owned);
        let expected_state = expected_state.map(str::to_owned);
        let first_login_user = first_login_user.map(str::to_owned);
        Box::pin(async move {
            let mut user = self
                .user_from_code(&code, state.as_deref(), expected_state.as_deref(), None)
                .await?;
            user.name = name_from_first_login(first_login_user.as_deref());
            Ok(user)
        })
    }
}

impl Provider for AppleProvider {
    fn name(&self) -> &str {
        "apple"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://appleid.apple.com/auth/authorize".to_owned()
    }

    fn token_url(&self) -> String {
        "https://appleid.apple.com/auth/token".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["name", "email"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn supports_id_token(&self) -> bool {
        true
    }

    fn code_fields(
        &self,
        state: Option<&str>,
        code_challenge: Option<&str>,
    ) -> Vec<(String, String)> {
        let mut fields = default_code_fields(self, state, code_challenge);
        // Wajib saat scope meminta name/email (Apple menolak bila tidak).
        fields.push(("response_mode".to_owned(), "form_post".to_owned()));
        fields
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        // Tidak ada userinfo endpoint: token di sini adalah ID token,
        // yang diverifikasi terhadap JWKS seperti di grant `social`.
        let token = token.to_owned();
        let audiences = self.config.audiences();
        Box::pin(async move {
            verify_rs256_token(
                &token,
                "https://appleid.apple.com/auth/keys",
                &["https://appleid.apple.com"],
                &audiences,
            )
            .await
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string(&raw, "sub").unwrap_or_default());
        user.email = string(&raw, "email");
        user.email_verified = boolean(&raw, "email_verified");
        user.raw = raw;
        user
    }

    fn user_from_token_response(
        &self,
        tokens: &TokenResponse,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
        // ID token datang langsung dari token endpoint Apple lewat TLS,
        // jadi signature-nya tidak perlu diverifikasi lagi (waiver yang
        // sama dipakai modul social framework) — tapi iss/aud/exp tetap
        // dicek.
        let audiences = self.config.audiences();
        let id_token = tokens.id_token.clone();
        let tokens = tokens.clone();
        Box::pin(async move {
            let Some(id_token) = id_token else {
                return Err(Error::provider(
                    "respons token Apple tidak membawa id_token",
                ));
            };
            let payload = id_token
                .split('.')
                .nth(1)
                .ok_or_else(|| Error::provider("id_token Apple bukan JWT"))?;
            let claims = decode_json_part(payload)?;
            check_claims(&claims, &["https://appleid.apple.com"], &audiences)?;
            let mut user = AppleProvider::map_claims(claims);
            user.token = Some(tokens.access_token.clone());
            user.refresh_token = tokens.refresh_token.clone();
            user.expires_in = tokens.expires_in;
            user.approved_scopes = tokens.approved_scopes.clone();
            Ok(user)
        })
    }
}

impl AppleProvider {
    /// Petakan klaim `id_token` menjadi [`User`] (tanpa nama — nama hanya
    /// ada di field `user` JSON login pertama).
    fn map_claims(claims: Value) -> User {
        let mut user = User::new(string(&claims, "sub").unwrap_or_default());
        user.email = string(&claims, "email");
        user.email_verified = boolean(&claims, "email_verified");
        user.raw = claims;
        user
    }
}

/// Nama dari field `user` JSON Apple, hanya dikirim saat login pertama.
/// Email di JSON ini TIDAK pernah dipakai untuk link akun.
fn name_from_first_login(user: Option<&str>) -> Option<String> {
    let user = user?;
    let value: Value = serde_json::from_str(user).ok()?;
    let first = value["name"]["firstName"].as_str();
    let last = value["name"]["lastName"].as_str();
    match (first, last) {
        (Some(first), Some(last)) => Some(format!("{first} {last}")),
        (Some(first), None) => Some(first.to_owned()),
        (None, Some(last)) => Some(last.to_owned()),
        (None, None) => None,
    }
}
