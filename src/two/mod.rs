//! OAuth2, mirror dari `Two\AbstractProvider` + semua provider di `Two/`.
//!
//! Upstream menyimpan state dan PKCE verifier di session lalu membaca
//! callback dari request. Crate ini tidak memegang session: [`Provider::redirect_url`]
//! mengembalikan [`Redirect`] yang membawa URL beserta `state` dan
//! `code_verifier` yang dibuat, supaya aplikasi menyimpannya sendiri di
//! session lalu memanggil [`Provider::user_from_code`] saat callback
//! datang.
//!
//! Trait [`Provider`] sengaja object-safe (method async mengembalikan
//! `Pin<Box<dyn Future>>`, pola yang sama dipakai framework di
//! `ErasedDriver`), supaya [`crate::Manager`] bisa menyimpan semua
//! driver sebagai `Box<dyn Provider>`.

use std::future::Future;
use std::pin::Pin;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::client;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::contracts::ProviderContract;
use crate::error::Error;
use crate::token::Token;
use crate::user::User;

pub mod apple;
pub mod bitbucket;
pub mod facebook;
pub mod github;
pub mod gitlab;
pub mod google;
pub mod linkedin;
pub mod slack;
pub mod twitch;
pub mod twitter;

/// Konfigurasi satu driver OAuth2: kredensial + perilaku request.
/// Sama seperti array `config` yang diterima `buildProvider` di upstream.
#[derive(Debug, Clone, Default)]
pub struct ProviderConfig {
    /// Client ID dari developer console provider.
    pub client_id: String,
    /// Client secret dari developer console provider.
    pub client_secret: String,
    /// URL callback yang didaftarkan ke provider.
    pub redirect_url: String,
    /// Audience tambahan yang diterima saat verifikasi ID token, selain
    /// `client_id` utama — mis. client ID Android + iOS untuk Google,
    /// atau bundle ID iOS + Services ID untuk Apple. Diisi dari env
    /// `<PROVIDER>_AUDIENCES` (dipisah koma) lewat [`crate::SocialiteConfig`].
    pub audiences: Vec<String>,
    /// Bila true, driver hanya menerima ID token (JWT) yang
    /// diverifikasi terhadap JWKS — access token ditolak. Dipasang oleh
    /// [`crate::Manager::verifier`] untuk alur mobile: access token
    /// Google/Facebook yang diterbitkan untuk aplikasi lain tidak boleh
    /// dipakai login di sini (serangan token substitution), karena jalur
    /// userinfo/Graph tidak mengecek audience sama sekali.
    pub id_token_only: bool,
    /// Scope tambahan di luar [`Provider::default_scopes`].
    pub scopes: Vec<String>,
    /// Parameter tambahan yang dikirim di authorize + token request
    /// (upstream: `with()`).
    pub parameters: Vec<(String, String)>,
    /// Bila true, state tidak dipakai (upstream: `stateless()`).
    pub stateless: bool,
    /// Bila true, PKCE dipakai (upstream: `enablePKCE()`).
    pub pkce: bool,
}

impl ProviderConfig {
    /// Konfigurasi baru dari tiga kunci wajib upstream.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            redirect_url: redirect_url.into(),
            ..Self::default()
        }
    }

    /// Audience yang diterima saat verifikasi ID token: `client_id`
    /// utama ditambah [`ProviderConfig::audiences`].
    pub fn audiences(&self) -> Vec<&str> {
        std::iter::once(self.client_id.as_str())
            .chain(self.audiences.iter().map(String::as_str))
            .collect()
    }

    /// Apakah ketiga kunci wajib sudah terisi.
    pub fn missing_keys(&self) -> Vec<&'static str> {
        let mut missing = Vec::new();
        if self.client_id.is_empty() {
            missing.push("client_id");
        }
        if self.client_secret.is_empty() {
            missing.push("client_secret");
        }
        if self.redirect_url.is_empty() {
            missing.push("redirect");
        }
        missing
    }
}

/// Hasil [`Provider::redirect_url`]: URL authorize + state dan PKCE
/// verifier yang dibuat untuk login ini. Aplikasi menyimpan `state` dan
/// `code_verifier` di session, lalu mengirimkannya lagi ke
/// [`Provider::user_from_code`] saat callback.
#[derive(Debug, Clone)]
pub struct Redirect {
    /// URL authorize lengkap, siap di-redirect.
    pub url: String,
    /// State acak (40 karakter), `None` bila provider stateless.
    pub state: Option<String>,
    /// PKCE code verifier (96 karakter), `None` bila PKCE tidak dipakai.
    pub code_verifier: Option<String>,
}

/// Respons mentah token endpoint, sesudah dinormalisasi.
/// Upstream membaca field-field ini dari array JSON respons.
#[derive(Debug, Clone, Default)]
pub struct TokenResponse {
    /// Access token yang diterbitkan.
    pub access_token: String,
    /// Refresh token, bila provider memberikannya.
    pub refresh_token: Option<String>,
    /// Sisa masa berlaku access token dalam detik.
    pub expires_in: Option<i64>,
    /// Scope yang disetujui pengguna.
    pub approved_scopes: Vec<String>,
    /// ID token OpenID Connect, bila provider memberikannya.
    pub id_token: Option<String>,
    /// Seluruh respons mentah token endpoint.
    pub raw: Value,
}

/// Cara kredensial dikirim saat tukar kode: lewat form (default upstream)
/// atau HTTP Basic auth (Bitbucket, Twitter/X).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TokenAuth {
    /// `client_id` + `client_secret` sebagai field form.
    Form,
    /// `Authorization: Basic base64(client_id:client_secret)`.
    BasicAuth,
}

/// Satu driver OAuth2, mirror dari `Two\AbstractProvider`.
///
/// Provider konkret hanya mengisi: nama, config, URL authorize/token,
/// scope default, [`Provider::get_user_by_token`], dan
/// [`Provider::map_user`]. Alur redirect, tukar kode, cek state, dan
/// refresh token sudah disediakan di sini, sama seperti upstream.
pub trait Provider: ProviderContract {
    /// Nama driver, mis. `"google"`. Dipakai `Manager` dan pesan error.
    fn name(&self) -> &str;

    /// Konfigurasi driver ini.
    fn config(&self) -> &ProviderConfig;

    /// Konfigurasi driver ini (untuk builder di bawah).
    fn config_mut(&mut self) -> &mut ProviderConfig;

    /// URL authorize provider.
    fn auth_url(&self) -> String;

    /// URL token provider.
    fn token_url(&self) -> String;

    /// Scope yang selalu diminta, sebelum scope tambahan dari config.
    fn default_scopes(&self) -> &[&str];

    /// Pemisah scope di query authorize. Default `,` seperti upstream;
    /// kebanyakan provider memakai `" "`.
    fn scope_separator(&self) -> &str {
        ","
    }

    /// Apakah driver ini memakai PKCE secara default (Twitter/X: true).
    fn default_pkce(&self) -> bool {
        false
    }

    /// Apakah driver ini memverifikasi ID token (JWT) terhadap JWKS.
    /// Benar untuk Google, Facebook (OIDC), dan Apple. Driver lain
    /// (GitHub, dsb.) tidak punya ID token: bila `id_token_only`
    /// dipasang, [`Provider::user_from_token`] menolak semua token
    /// dari driver itu.
    fn supports_id_token(&self) -> bool {
        false
    }

    /// Cara kredensial dikirim saat tukar kode. Default lewat form.
    fn token_auth(&self) -> TokenAuth {
        TokenAuth::Form
    }

    /// Scope efektif: scope config bila ada, kalau tidak scope default.
    fn effective_scopes(&self) -> Vec<String> {
        if self.config().scopes.is_empty() {
            self.default_scopes()
                .iter()
                .map(|scope| (*scope).to_owned())
                .collect()
        } else {
            self.config().scopes.clone()
        }
    }

    /// Apakah PKCE dipakai untuk login ini.
    fn uses_pkce(&self) -> bool {
        self.config().pkce || self.default_pkce()
    }

    /// Apakah state dipakai. Kebalikan dari `stateless` di config.
    fn is_stateless(&self) -> bool {
        self.config().stateless
    }

    /// Alias kontrak untuk [`Provider::redirect_url`].
    fn redirect(&self) -> Redirect {
        self.redirect_url()
    }

    /// Field query untuk authorize URL. Provider bisa override bila
    /// perlu mengubah field (Slack: `user_scope`; Twitter: `state`
    /// stateless).
    fn code_fields(
        &self,
        state: Option<&str>,
        code_challenge: Option<&str>,
    ) -> Vec<(String, String)> {
        default_code_fields(self, state, code_challenge)
    }

    /// Bangun authorize URL + state + PKCE verifier untuk satu login.
    /// Sama seperti `AbstractProvider::redirect()`, tanpa session.
    fn redirect_url(&self) -> Redirect {
        let state = if self.is_stateless() {
            None
        } else {
            Some(laravel::str::random(40))
        };
        let (verifier, challenge) = if self.uses_pkce() {
            let verifier = laravel::str::random(96);
            (Some(verifier.clone()), Some(pkce_challenge(&verifier)))
        } else {
            (None, None)
        };
        let url = build_auth_url(
            &self.auth_url(),
            &self.code_fields(state.as_deref(), challenge.as_deref()),
        );
        Redirect {
            url,
            state,
            code_verifier: verifier,
        }
    }

    /// Profil mentah pengguna dari access token. Setiap provider
    /// mengimplementasikannya sesuai API-nya (userinfo, Graph, dsb).
    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>>;

    /// Petakan respons mentah provider menjadi [`User`].
    fn map_user(&self, raw: Value) -> User;

    /// Bangun [`User`] dari respons token: ambil profil lewat
    /// [`Provider::get_user_by_token`], lalu tempel tokennya. Provider
    /// yang identitasnya ada di ID token (Apple) override method ini.
    fn user_from_token_response(
        &self,
        tokens: &TokenResponse,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
        // Klon field token dulu supaya future yang dikembalikan hanya
        // meminjam `self` (bukan `tokens` juga) — dua lifetime berbeda
        // tidak bisa dipinjam sekaligus oleh future ini.
        let access_token = tokens.access_token.clone();
        let refresh_token = tokens.refresh_token.clone();
        let expires_in = tokens.expires_in;
        let approved_scopes = tokens.approved_scopes.clone();
        Box::pin(async move {
            let raw = self.get_user_by_token(&access_token).await?;
            let mut user = self.map_user(raw);
            user.token = Some(access_token);
            user.refresh_token = refresh_token;
            user.expires_in = expires_in;
            user.approved_scopes = approved_scopes;
            Ok(user)
        })
    }

    /// Tukar kode callback menjadi [`User`]. State dicek dulu seperti
    /// `hasInvalidState()` di upstream: bila tidak stateless, `state`
    /// callback harus sama dengan yang disimpan saat redirect.
    fn user_from_code(
        &self,
        code: &str,
        state: Option<&str>,
        expected_state: Option<&str>,
        code_verifier: Option<&str>,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
        let code = code.to_owned();
        let state = state.map(str::to_owned);
        let expected_state = expected_state.map(str::to_owned);
        let code_verifier = code_verifier.map(str::to_owned);
        Box::pin(async move {
            if !self.is_stateless() {
                let valid = match (&state, &expected_state) {
                    (Some(got), Some(expected)) => constant_time_eq(got, expected),
                    _ => false,
                };
                if !valid {
                    return Err(Error::InvalidState);
                }
            }
            let tokens = self.exchange_code(&code, code_verifier.as_deref()).await?;
            self.user_from_token_response(&tokens).await
        })
    }

    /// Ambil [`User`] dari access token yang sudah dikenal, sama seperti
    /// `userFromToken()` di upstream.
    fn user_from_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
        let token = token.to_owned();
        Box::pin(async move {
            // Jalur `id_token_only` (verifier mobile): provider tanpa
            // verifikasi ID token menolak semua token — access token
            // mereka tidak bisa dicek audience-nya.
            if self.config().id_token_only && !self.supports_id_token() {
                return Err(Error::provider("provider ini tidak memverifikasi ID token"));
            }
            let raw = self.get_user_by_token(&token).await?;
            let mut user = self.map_user(raw);
            user.token = Some(token);
            Ok(user)
        })
    }

    /// Tukar kode authorize menjadi respons token. Field mengikuti
    /// `getTokenFields()` upstream; provider yang butuh Basic auth
    /// (Bitbucket, Twitter/X) cukup override [`Provider::token_auth`].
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
        fields.extend(config.parameters.iter().cloned());
        let token_url = self.token_url();
        let token_auth = self.token_auth();
        let client_id = config.client_id.clone();
        let client_secret = config.client_secret.clone();
        Box::pin(async move {
            let raw =
                post_token_form(&token_url, fields, token_auth, &client_id, &client_secret).await?;
            parse_token_response(raw)
        })
    }

    /// Perbarui access token dengan refresh token, sama seperti
    /// `refreshToken()` di upstream. Bila respons tidak membawa refresh
    /// token baru, refresh token lama tetap dipakai (perilaku override
    /// Google di upstream).
    fn refresh_token(
        &self,
        refresh_token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Token, Error>> + Send + '_>> {
        let config = self.config();
        let fields = vec![
            ("grant_type".to_owned(), "refresh_token".to_owned()),
            ("refresh_token".to_owned(), refresh_token.to_owned()),
            ("client_id".to_owned(), config.client_id.clone()),
            ("client_secret".to_owned(), config.client_secret.clone()),
        ];
        let token_url = self.token_url();
        let token_auth = self.token_auth();
        let client_id = config.client_id.clone();
        let client_secret = config.client_secret.clone();
        let old_refresh = refresh_token.to_owned();
        Box::pin(async move {
            let raw =
                post_token_form(&token_url, fields, token_auth, &client_id, &client_secret).await?;
            let response = parse_token_response(raw)?;
            Ok(Token::new(
                response.access_token,
                response.refresh_token.or(Some(old_refresh)),
                response.expires_in,
                response.approved_scopes,
            ))
        })
    }

    /// Tambah scope ke scope yang sudah ada (upstream: `scopes()`).
    /// `where Self: Sized` supaya trait tetap object-safe.
    fn add_scopes(&mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> &mut Self
    where
        Self: Sized,
    {
        let config = self.config_mut();
        for scope in scopes {
            let scope = scope.into();
            if !config.scopes.contains(&scope) {
                config.scopes.push(scope);
            }
        }
        self
    }

    /// Ganti seluruh scope (upstream: `setScopes()`).
    /// `where Self: Sized` supaya trait tetap object-safe.
    fn set_scopes(&mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> &mut Self
    where
        Self: Sized,
    {
        let mut scopes: Vec<String> = scopes.into_iter().map(Into::into).collect();
        scopes.dedup();
        self.config_mut().scopes = scopes;
        self
    }

    /// Matikan pemakaian state (upstream: `stateless()`).
    /// `where Self: Sized` supaya trait tetap object-safe.
    fn stateless(&mut self) -> &mut Self
    where
        Self: Sized,
    {
        self.config_mut().stateless = true;
        self
    }

    /// Nyalakan PKCE untuk login berikutnya (upstream: `enablePKCE()`).
    /// `where Self: Sized` supaya trait tetap object-safe.
    fn enable_pkce(&mut self) -> &mut Self
    where
        Self: Sized,
    {
        self.config_mut().pkce = true;
        self
    }

    /// Ganti redirect URL (upstream: `redirectUrl()`).
    /// `where Self: Sized` supaya trait tetap object-safe.
    fn set_redirect_url(&mut self, url: impl Into<String>) -> &mut Self
    where
        Self: Sized,
    {
        self.config_mut().redirect_url = url.into();
        self
    }

    /// Tambah parameter kustom untuk authorize + token request
    /// (upstream: `with()`).
    /// `where Self: Sized` supaya trait tetap object-safe.
    fn with(
        &mut self,
        parameters: impl IntoIterator<Item = (impl Into<String>, impl Into<String>)>,
    ) -> &mut Self
    where
        Self: Sized,
    {
        self.config_mut().parameters = parameters
            .into_iter()
            .map(|(key, value)| (key.into(), value.into()))
            .collect();
        self
    }
}

/// Field query standar untuk authorize URL (dipakai default
/// [`Provider::code_fields`] dan override Slack).
/// Generik atas `P: Provider + ?Sized` supaya bisa dipanggil dari
/// method trait yang `Self`-nya belum tentu `Sized`.
pub(crate) fn default_code_fields<P: Provider + ?Sized>(
    provider: &P,
    state: Option<&str>,
    code_challenge: Option<&str>,
) -> Vec<(String, String)> {
    let config = provider.config();
    let mut fields = vec![
        ("client_id".to_owned(), config.client_id.clone()),
        ("redirect_uri".to_owned(), config.redirect_url.clone()),
        (
            "scope".to_owned(),
            provider.effective_scopes().join(provider.scope_separator()),
        ),
        ("response_type".to_owned(), "code".to_owned()),
    ];
    if let Some(state) = state {
        fields.push(("state".to_owned(), state.to_owned()));
    }
    if let Some(challenge) = code_challenge {
        fields.push(("code_challenge".to_owned(), challenge.to_owned()));
        fields.push(("code_challenge_method".to_owned(), "S256".to_owned()));
    }
    fields.extend(config.parameters.iter().cloned());
    fields
}

/// POST form ke token endpoint dan baca JSON responsenya.
/// Dipakai `exchange_code`/`refresh_token` default dan override Slack
/// (yang perlu membuka `authed_user` dari respons).
pub(crate) async fn post_token_form(
    token_url: &str,
    fields: Vec<(String, String)>,
    token_auth: TokenAuth,
    client_id: &str,
    client_secret: &str,
) -> Result<Value, Error> {
    let mut request = client::post(token_url).form(fields).accept_json();
    if token_auth == TokenAuth::BasicAuth {
        request = request.basic_auth(client_id, client_secret);
    }
    Ok(request.ensure_successful().await?.json()?)
}

/// Normalisasi respons token endpoint menjadi [`TokenResponse`].
/// Membaca `expires_in` atau `expires` (Facebook), dan `scope` sebagai
/// string (dipisah koma/spasi) atau array (Twitch).
pub fn parse_token_response(raw: Value) -> Result<TokenResponse, Error> {
    let access_token = raw
        .get("access_token")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::provider("respons token tidak membawa access_token"))?
        .to_owned();
    let refresh_token = raw
        .get("refresh_token")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let expires_in = raw
        .get("expires_in")
        .or_else(|| raw.get("expires"))
        .and_then(number_or_numeric_string);
    let approved_scopes = match raw.get("scope") {
        Some(Value::String(scope)) => split_scopes(scope),
        Some(Value::Array(scopes)) => scopes
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => Vec::new(),
    };
    let id_token = raw
        .get("id_token")
        .and_then(Value::as_str)
        .map(str::to_owned);
    Ok(TokenResponse {
        access_token,
        refresh_token,
        expires_in,
        approved_scopes,
        id_token,
        raw,
    })
}

fn number_or_numeric_string(value: &Value) -> Option<i64> {
    match value {
        Value::Number(number) => number.as_i64(),
        Value::String(text) => text.parse().ok(),
        _ => None,
    }
}

fn split_scopes(scope: &str) -> Vec<String> {
    scope
        .split([',', ' '])
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

/// PKCE S256 code challenge: base64url(SHA256(verifier)) tanpa padding.
pub fn pkce_challenge(verifier: &str) -> String {
    let hashed = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hashed)
}

/// Bangun URL authorize dari base + field query, dengan percent-encoding
/// RFC 3986 (spasi jadi `%20`, bukan `+`) seperti `http_build_query`
/// dengan `PHP_QUERY_RFC3986` di upstream.
pub fn build_auth_url(base: &str, fields: &[(String, String)]) -> String {
    let query = fields
        .iter()
        .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
        .collect::<Vec<_>>()
        .join("&");
    format!("{base}?{query}")
}

/// Percent-encoding RFC 3986: semua byte kecuali `A-Z a-z 0-9 - _ . ~`.
pub fn percent_encode(input: &str) -> String {
    let mut encoded = String::with_capacity(input.len());
    for byte in input.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(byte as char)
            }
            _ => encoded.push_str(&format!("%{byte:02X}")),
        }
    }
    encoded
}

/// Perbandingan string waktu-konstan (seperti `hash_equals` di upstream),
/// supaya state tidak bisa ditebak lewat timing.
fn constant_time_eq(left: &str, right: &str) -> bool {
    if left.len() != right.len() {
        return false;
    }
    left.bytes()
        .zip(right.bytes())
        .fold(0u8, |diff, (a, b)| diff | (a ^ b))
        == 0
}
