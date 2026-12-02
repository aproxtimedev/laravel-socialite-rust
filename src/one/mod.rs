//! OAuth1, mirror dari `One\AbstractProvider`.
//!
//! Upstream memakai `league/oauth1-client`: kredensial sementara disimpan
//! di session, lalu ditukar dengan `oauth_verifier` menjadi kredensial
//! token. Crate ini tidak memegang session: [`OAuth1::temporary_credentials`]
//! mengembalikan kredensial sementara supaya aplikasi menyimpannya
//! sendiri, lalu [`OAuth1::token_credentials`] menukarnya.
//!
//! Signing HMAC-SHA1 mengikuti RFC 5849 dan diimplementasikan manual
//! (crate `hmac` + `sha1`), karena tidak ada client OAuth1 di framework.

use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use hmac::{Hmac, KeyInit, Mac};
use laravel::http::client;
use serde_json::Value;
use sha1::Sha1;

use crate::error::Error;
use crate::two::percent_encode;

pub mod twitter;

/// Konfigurasi OAuth1: consumer key/secret + callback.
#[derive(Debug, Clone, Default)]
pub struct OAuth1Config {
    /// Consumer key (client ID).
    pub consumer_key: String,
    /// Consumer secret (client secret).
    pub consumer_secret: String,
    /// URL callback yang didaftarkan ke provider.
    pub callback_url: String,
}

impl OAuth1Config {
    /// Konfigurasi baru dari tiga kunci wajib.
    pub fn new(
        consumer_key: impl Into<String>,
        consumer_secret: impl Into<String>,
        callback_url: impl Into<String>,
    ) -> Self {
        Self {
            consumer_key: consumer_key.into(),
            consumer_secret: consumer_secret.into(),
            callback_url: callback_url.into(),
        }
    }
}

/// Kredensial sementara (request token) dari langkah pertama OAuth1.
#[derive(Debug, Clone)]
pub struct TemporaryCredentials {
    /// `oauth_token` sementara.
    pub token: String,
    /// `oauth_token_secret` sementara.
    pub secret: String,
}

/// Kredensial token (access token) sesudah pengguna menyetujui.
#[derive(Debug, Clone)]
pub struct TokenCredentials {
    /// `oauth_token`.
    pub token: String,
    /// `oauth_token_secret`.
    pub secret: String,
}

/// Client OAuth1 generik (endpoint bisa diatur per provider).
/// Untuk Twitter pakai [`twitter::TwitterOneProvider`].
#[derive(Debug, Clone)]
pub struct OAuth1 {
    /// Konfigurasi consumer.
    pub config: OAuth1Config,
    /// URL request token.
    pub request_token_url: String,
    /// URL authorize.
    pub authorize_url: String,
    /// URL access token.
    pub access_token_url: String,
    /// URL profil pengguna.
    pub user_url: String,
}

impl OAuth1 {
    /// Client baru dengan endpoint yang diberikan.
    pub fn new(
        config: OAuth1Config,
        request_token_url: impl Into<String>,
        authorize_url: impl Into<String>,
        access_token_url: impl Into<String>,
        user_url: impl Into<String>,
    ) -> Self {
        Self {
            config,
            request_token_url: request_token_url.into(),
            authorize_url: authorize_url.into(),
            access_token_url: access_token_url.into(),
            user_url: user_url.into(),
        }
    }

    /// Minta kredensial sementara ke provider (langkah 1 OAuth1).
    /// Aplikasi menyimpan hasilnya (mis. di session) sebelum redirect.
    pub async fn temporary_credentials(&self) -> Result<TemporaryCredentials, Error> {
        let params = vec![(
            "oauth_callback".to_owned(),
            self.config.callback_url.clone(),
        )];
        let response = self
            .signed_post(&self.request_token_url.clone(), &params, None)
            .await?;
        let fields = parse_form_response(&response);
        let token = find_field(&fields, "oauth_token")
            .ok_or_else(|| Error::provider("respons request token tidak membawa oauth_token"))?;
        let secret = find_field(&fields, "oauth_token_secret").ok_or_else(|| {
            Error::provider("respons request token tidak membawa oauth_token_secret")
        })?;
        Ok(TemporaryCredentials {
            token: token.to_owned(),
            secret: secret.to_owned(),
        })
    }

    /// URL authorize untuk kredensial sementara ini (langkah 2 OAuth1).
    pub fn authorization_url(&self, temporary: &TemporaryCredentials) -> String {
        format!(
            "{}?oauth_token={}",
            self.authorize_url,
            percent_encode(&temporary.token)
        )
    }

    /// Tukar kredensial sementara + `oauth_verifier` menjadi kredensial
    /// token (langkah 3 OAuth1).
    pub async fn token_credentials(
        &self,
        temporary: &TemporaryCredentials,
        verifier: &str,
    ) -> Result<TokenCredentials, Error> {
        let params = vec![
            ("oauth_token".to_owned(), temporary.token.clone()),
            ("oauth_verifier".to_owned(), verifier.to_owned()),
        ];
        let response = self
            .signed_post(
                &self.access_token_url.clone(),
                &params,
                Some(&temporary.secret),
            )
            .await?;
        let fields = parse_form_response(&response);
        let token = find_field(&fields, "oauth_token")
            .ok_or_else(|| Error::provider("respons access token tidak membawa oauth_token"))?;
        let secret = find_field(&fields, "oauth_token_secret").ok_or_else(|| {
            Error::provider("respons access token tidak membawa oauth_token_secret")
        })?;
        Ok(TokenCredentials {
            token: token.to_owned(),
            secret: secret.to_owned(),
        })
    }

    /// Ambil profil pengguna dengan kredensial token. `query` adalah
    /// parameter query endpoint-nya (masuk ke signature juga).
    pub async fn user_details(
        &self,
        token: &TokenCredentials,
        query: &[(String, String)],
    ) -> Result<Value, Error> {
        let (base_url, existing) = match self.user_url.split_once('?') {
            Some((base, query)) => (base.to_owned(), Some(query.to_owned())),
            None => (self.user_url.clone(), None),
        };
        let mut params: Vec<(String, String)> = query.to_vec();
        if let Some(existing) = &existing {
            params.extend(parse_form_response(existing));
        }
        let header = self.authorization_header(
            "GET",
            &base_url,
            &[],
            &params,
            Some(&token.token),
            Some(&token.secret),
        );
        let url = if params.is_empty() {
            base_url
        } else {
            let query = params
                .iter()
                .map(|(key, value)| format!("{}={}", percent_encode(key), percent_encode(value)))
                .collect::<Vec<_>>()
                .join("&");
            format!("{base_url}?{query}")
        };
        let user: Value = client::get(url)
            .header("Authorization", header)
            .accept_json()
            .ensure_successful()
            .await?
            .json()?;
        Ok(user)
    }

    /// POST bertanda tangan OAuth1 ke URL dengan parameter OAuth
    /// (masuk header `Authorization`).
    async fn signed_post(
        &self,
        url: &str,
        oauth_params: &[(String, String)],
        token_secret: Option<&str>,
    ) -> Result<String, Error> {
        let header = self.authorization_header("POST", url, oauth_params, &[], None, token_secret);
        let response = client::post(url)
            .header("Authorization", header)
            .ensure_successful()
            .await?;
        Ok(response.text().into_owned())
    }

    /// Header `Authorization: OAuth ...` dengan signature HMAC-SHA1.
    /// `oauth_params` masuk header dan signature; `extra_params`
    /// (mis. query) hanya masuk signature.
    fn authorization_header(
        &self,
        method: &str,
        base_url: &str,
        oauth_params: &[(String, String)],
        extra_params: &[(String, String)],
        token: Option<&str>,
        token_secret: Option<&str>,
    ) -> String {
        let mut oauth = vec![
            (
                "oauth_consumer_key".to_owned(),
                self.config.consumer_key.clone(),
            ),
            ("oauth_nonce".to_owned(), laravel::str::random(32)),
            ("oauth_signature_method".to_owned(), "HMAC-SHA1".to_owned()),
            ("oauth_timestamp".to_owned(), unix_timestamp().to_string()),
            ("oauth_version".to_owned(), "1.0".to_owned()),
        ];
        if let Some(token) = token {
            oauth.push(("oauth_token".to_owned(), token.to_owned()));
        }
        oauth.extend(oauth_params.iter().cloned());
        let mut all: Vec<(String, String)> = oauth.clone();
        all.extend(extra_params.iter().cloned());
        let signature = sign(
            method,
            base_url,
            &all,
            &self.config.consumer_secret,
            token_secret.unwrap_or(""),
        );
        oauth.push(("oauth_signature".to_owned(), signature));
        let header = oauth
            .iter()
            .map(|(key, value)| format!("{}=\"{}\"", percent_encode(key), percent_encode(value)))
            .collect::<Vec<_>>()
            .join(", ");
        format!("OAuth {header}")
    }
}

/// Signature HMAC-SHA1 (RFC 5849 §3.4.2): base string dari method, URL,
/// dan parameter yang diurutkan; kunci dari consumer secret + token secret.
pub fn sign(
    method: &str,
    base_url: &str,
    params: &[(String, String)],
    consumer_secret: &str,
    token_secret: &str,
) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(key, value)| (percent_encode(key), percent_encode(value)))
        .collect();
    encoded.sort();
    let param_string = encoded
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join("&");
    let base_string = format!(
        "{}&{}&{}",
        method.to_uppercase(),
        percent_encode(base_url),
        percent_encode(&param_string)
    );
    let key = format!(
        "{}&{}",
        percent_encode(consumer_secret),
        percent_encode(token_secret)
    );
    let mut mac = Hmac::<Sha1>::new_from_slice(key.as_bytes())
        .expect("HMAC menerima kunci sepanjang apa pun");
    mac.update(base_string.as_bytes());
    BASE64.encode(mac.finalize().into_bytes())
}

/// Detik Unix sekarang, untuk `oauth_timestamp`.
fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0)
}

/// Cari nilai satu field dari respons form-urlencoded yang sudah di-parse.
fn find_field<'a>(fields: &'a [(String, String)], key: &str) -> Option<&'a str> {
    fields
        .iter()
        .find(|(field_key, _)| field_key == key)
        .map(|(_, value)| value.as_str())
}

/// Parse respons `application/x-www-form-urlencoded` (`a=1&b=2`)
/// menjadi map, dengan decode `%XX` dan `+` → spasi.
pub fn parse_form_response(body: &str) -> Vec<(String, String)> {
    body.split('&')
        .filter_map(|pair| {
            let (key, value) = pair.split_once('=')?;
            Some((form_decode(key), form_decode(value)))
        })
        .collect()
}

/// Decode satu nilai form-urlencoded.
fn form_decode(input: &str) -> String {
    let mut decoded = Vec::with_capacity(input.len());
    let bytes = input.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' if index + 2 < bytes.len() => {
                if let Ok(byte) = u8::from_str_radix(&input[index + 1..index + 3], 16) {
                    decoded.push(byte);
                    index += 3;
                } else {
                    decoded.push(bytes[index]);
                    index += 1;
                }
            }
            byte => {
                decoded.push(byte);
                index += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}
