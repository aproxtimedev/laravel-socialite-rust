//! Verifikasi token JWT RS256 terhadap JWKS provider.
//!
//! Dipakai provider yang menerima ID token dari client atau dari token
//! endpoint yang tidak bisa dipercaya begitu saja: Google (saat token
//! berupa JWT), Facebook OIDC, dan Apple saat `user_from_token` dipanggil
//! dengan ID token dari aplikasi mobile.
//!
//! Aturannya sama seperti upstream: signature diverifikasi dengan kunci
//! publik dari JWKS, lalu `iss`, `aud`, dan `exp` dicek. Token yang
//! datang langsung dari token endpoint provider lewat TLS tidak perlu
//! lewat sini — lihat `two::apple` dan `two::google`.
//!
//! Perilaku penting untuk alur mobile (diperbaiki dari review 2026-12-02):
//!
//! - `iss` dan `aud` menerima **daftar** — Google menerbitkan `iss`
//!   `https://accounts.google.com` dan `accounts.google.com`, dan
//!   aplikasi mobile butuh dua `aud` (client ID Android + iOS; Apple:
//!   bundle ID iOS + Services ID).
//! - JWKS di-**cache 5 menit** per URL (seperti PHP yang menyimpan kunci
//!   Apple 5 menit), supaya tiap login tidak fetch ulang dan tidak kena
//!   rate limit provider. Bila `kid` token tidak ada di cache (provider
//!   baru merotasi kunci), JWKS diambil ulang sekali sebelum token
//!   ditolak. Panggil [`clear_jwks_cache`] di test yang memalsukan JWKS,
//!   supaya cache dari test lain tidak terpakai.
//! - `exp` **wajib** ada; token tanpa `exp` ditolak. Selisih jam server
//!   ditoleransi [`CLOCK_SKEW_LEEWAY`] (5 detik), dan `iat`/`nbf` dicek
//!   bila ada.
//! - Kunci non-RSA di JWKS dilewati (bukan membuat seluruh parsing
//!   gagal), dan header `alg` harus `RS256`. Entri JWKS tanpa `kid`
//!   juga dilewati — ia tidak bisa dicocokkan dengan token.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::client;
use rsa::pkcs1v15::{Signature, VerifyingKey};
use rsa::sha2::Sha256;
use rsa::signature::Verifier;
use rsa::{BigUint, RsaPublicKey};
use serde::Deserialize;
use serde_json::Value;

use crate::error::Error;

/// Toleransi selisih jam antara server kita dan provider (detik).
/// `google/apiclient` memakai minimal 1 detik, Apple di PHP 3 detik;
/// 5 detik memberi ruang untuk keduanya.
pub const CLOCK_SKEW_LEEWAY: i64 = 5;

/// Masa berlaku cache JWKS per URL (detik) — sama seperti PHP yang
/// menyimpan kunci Apple di cache 5 menit.
pub const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);

/// Verifikasi ID token RS256: signature lewat JWKS (di-cache), lalu
/// `iss`, `aud`, `exp` dicek. `expected_issuers` dan
/// `expected_audiences` adalah daftar yang diterima — `iss` harus salah
/// satu darinya, dan `aud` (string atau array) harus menyinggung salah
/// satu darinya. Mengembalikan klaim bila semuanya cocok.
pub async fn verify_rs256_token(
    id_token: &str,
    jwks_url: &str,
    expected_issuers: &[&str],
    expected_audiences: &[&str],
) -> Result<Value, Error> {
    let mut parts = id_token.split('.');
    let (Some(header), Some(payload), Some(signature)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(Error::provider("ID token bukan JWT yang valid"));
    };
    if parts.next().is_some() {
        return Err(Error::provider("ID token bukan JWT yang valid"));
    }

    let header_json: Value = decode_json_part(header)?;
    if header_json.get("alg").and_then(Value::as_str) != Some("RS256") {
        return Err(Error::provider("ID token bukan RS256"));
    }
    let kid = header_json
        .get("kid")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::provider("ID token tidak membawa kid"))?;

    let jwks = fetch_jwks(jwks_url, false).await?;
    let key = match jwks.keys.iter().find(|key| key.kid.as_deref() == Some(kid)) {
        Some(key) => key.clone(),
        None => {
            // Provider mungkin baru merotasi kunci: ambil JWKS segar
            // sekali sebelum menolak token, supaya token dengan `kid`
            // baru tidak ditolak sampai cache 5 menit kedaluwarsa.
            let fresh = fetch_jwks(jwks_url, true).await?;
            fresh
                .keys
                .iter()
                .find(|key| key.kid.as_deref() == Some(kid))
                .ok_or_else(|| Error::provider("JWKS tidak punya kunci untuk ID token ini"))?
                .clone()
        }
    };
    verify_with_key(
        header,
        payload,
        signature,
        &key,
        expected_issuers,
        expected_audiences,
    )
}

/// Verifikasi signature + klaim dengan satu kunci JWKS yang sudah dipilih.
fn verify_with_key(
    header: &str,
    payload: &str,
    signature: &str,
    key: &Jwk,
    expected_issuers: &[&str],
    expected_audiences: &[&str],
) -> Result<Value, Error> {
    let public_key = key
        .rsa_public_key()
        .ok_or_else(|| Error::provider("kunci JWKS bukan RSA"))?;

    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| Error::provider("signature ID token tidak bisa dibaca"))?;
    let signature = Signature::try_from(signature_bytes.as_slice())
        .map_err(|_| Error::provider("signature ID token tidak bisa dibaca"))?;
    VerifyingKey::<Sha256>::new(public_key)
        .verify(format!("{header}.{payload}").as_bytes(), &signature)
        .map_err(|_| Error::provider("signature ID token tidak cocok"))?;

    let claims = decode_json_part(payload)?;
    check_claims(&claims, expected_issuers, expected_audiences)?;

    Ok(claims)
}

/// Decode satu bagian JWT (header/payload) menjadi JSON object.
pub fn decode_json_part(part: &str) -> Result<Value, Error> {
    URL_SAFE_NO_PAD
        .decode(part)
        .ok()
        .and_then(|bytes| serde_json::from_slice(&bytes).ok())
        .filter(Value::is_object)
        .ok_or_else(|| Error::provider("bagian JWT bukan JSON object"))
}

/// Cek `iss`, `aud`, `exp`, `iat`, `nbf` pada klaim. Dipakai juga oleh
/// Apple, yang tokennya datang langsung dari endpoint token lewat TLS
/// (signature tidak perlu diverifikasi lagi di situ).
pub fn check_claims(
    claims: &Value,
    expected_issuers: &[&str],
    expected_audiences: &[&str],
) -> Result<(), Error> {
    let issuer = claims.get("iss").and_then(Value::as_str);
    if !issuer.is_some_and(|iss| expected_issuers.contains(&iss)) {
        return Err(Error::provider("ID token dari issuer yang salah"));
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => expected_audiences.contains(&aud.as_str()),
        Some(Value::Array(auds)) => auds
            .iter()
            .filter_map(Value::as_str)
            .any(|aud| expected_audiences.contains(&aud)),
        _ => false,
    };
    if !audience_ok {
        return Err(Error::provider("ID token bukan untuk aplikasi ini"));
    }

    // `laravel::now()` (bukan SystemTime) supaya test bisa memajukan
    // waktu seperti bagian framework lainnya.
    let now = laravel::now().timestamp().as_second();
    // `exp` wajib: token tanpa masa kedaluwarsa tidak boleh lolos.
    let Some(exp) = claims.get("exp").and_then(Value::as_i64) else {
        return Err(Error::provider("ID token tidak membawa exp"));
    };
    if exp <= now - CLOCK_SKEW_LEEWAY {
        return Err(Error::provider("ID token sudah kedaluwarsa"));
    }
    // `iat`/`nbf` dicek bila ada: token tidak boleh berasal dari masa
    // depan (di luar toleransi selisih jam).
    if claims
        .get("iat")
        .and_then(Value::as_i64)
        .is_some_and(|iat| iat > now + CLOCK_SKEW_LEEWAY)
    {
        return Err(Error::provider("ID token diterbitkan di masa depan"));
    }
    if claims
        .get("nbf")
        .and_then(Value::as_i64)
        .is_some_and(|nbf| nbf > now + CLOCK_SKEW_LEEWAY)
    {
        return Err(Error::provider("ID token belum berlaku"));
    }

    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Deserialize)]
struct Jwk {
    /// ID kunci. Opsional: satu entri JWKS tanpa `kid` tidak boleh
    /// membuat parsing seluruh daftar kunci gagal (entri itu dilewati
    /// saat mencari kunci, karena tidak bisa dicocokkan).
    #[serde(default)]
    kid: Option<String>,
    /// Jenis kunci. Kunci non-RSA dilewati saat verifikasi (lihat
    /// [`Jwk::rsa_public_key`]) — `n`/`e` yang tidak ada tidak boleh
    /// membuat parsing seluruh daftar kunci gagal.
    #[serde(default)]
    kty: Option<String>,
    #[serde(default)]
    n: Option<String>,
    #[serde(default)]
    e: Option<String>,
}

impl Jwk {
    /// Kunci publik RSA dari JWK ini, atau `None` bila kuncinya bukan
    /// RSA (mis. EC) atau `n`/`e`-nya tidak ada / tidak bisa dibaca.
    fn rsa_public_key(&self) -> Option<RsaPublicKey> {
        if !matches!(self.kty.as_deref(), None | Some("RSA")) {
            return None;
        }
        let n = URL_SAFE_NO_PAD.decode(self.n.as_ref()?).ok()?;
        let e = URL_SAFE_NO_PAD.decode(self.e.as_ref()?).ok()?;
        RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e)).ok()
    }
}

struct CachedJwks {
    fetched_at: Instant,
    /// Kapan terakhir ambil-ulang paksa untuk URL ini. Tanpa ini,
    /// token palsu dengan `kid` acak memicu satu request keluar ke
    /// Google/Apple di setiap request — dibanjiri, server kita bisa
    /// kena rate limit dan login yang sah ikut gagal.
    last_forced_refresh: Option<Instant>,
    jwks: Jwks,
}

/// Jeda minimum antar ambil-ulang paksa JWKS per URL.
pub const JWKS_FORCE_REFRESH_MIN_INTERVAL: Duration = Duration::from_secs(30);

static JWKS_CACHE: LazyLock<Mutex<HashMap<String, CachedJwks>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Ambil JWKS, memakai cache 5 menit per URL bila masih segar.
/// `force_refresh` melewati cache (dipakai saat `kid` tidak ditemukan,
/// karena provider mungkin baru merotasi kunci) — tapi paling sering
/// sekali per 30 detik per URL: bila ambil-ulang sudah terjadi dalam
/// jangka itu, JWKS cache dipakai lagi dan token ditolak tanpa
/// request keluar.
async fn fetch_jwks(url: &str, force_refresh: bool) -> Result<Jwks, Error> {
    if !force_refresh
        && let Some(cached) = JWKS_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get(url)
            .filter(|cached| cached.fetched_at.elapsed() < JWKS_CACHE_TTL)
    {
        return Ok(cached.jwks.clone());
    }

    if force_refresh {
        let mut cache = JWKS_CACHE
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(entry) = cache.get_mut(url) {
            if let Some(last) = entry.last_forced_refresh
                && last.elapsed() < JWKS_FORCE_REFRESH_MIN_INTERVAL
            {
                // Terlalu cepat sejak ambil-ulang terakhir: pakai
                // JWKS cache — `kid` tetap tidak ketemu, jadi token
                // ditolak tanpa request keluar.
                return Ok(entry.jwks.clone());
            }
            entry.last_forced_refresh = Some(Instant::now());
        }
    }

    let jwks: Jwks = client::get(url)
        .accept_json()
        .ensure_successful()
        .await?
        .json()?;
    JWKS_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .insert(
            url.to_owned(),
            CachedJwks {
                fetched_at: Instant::now(),
                last_forced_refresh: if force_refresh {
                    Some(Instant::now())
                } else {
                    None
                },
                jwks: jwks.clone(),
            },
        );
    Ok(jwks)
}

/// Kosongkan cache JWKS. Dipakai test yang memalsukan JWKS (supaya kunci
/// palsu dari test lain tidak terpakai) dan bila kunci provider dirotasi
/// secara darurat.
pub fn clear_jwks_cache() {
    JWKS_CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .clear();
}
