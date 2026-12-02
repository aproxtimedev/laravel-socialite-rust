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

/// Verifikasi ID token RS256: signature lewat JWKS, lalu `iss`, `aud`,
/// `exp`. Mengembalikan klaim bila semuanya cocok.
pub async fn verify_rs256_token(
    id_token: &str,
    jwks_url: &str,
    expected_issuer: &str,
    expected_audience: &str,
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
    let kid = header_json
        .get("kid")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::provider("ID token tidak membawa kid"))?;

    #[derive(Deserialize)]
    struct Jwks {
        keys: Vec<Jwk>,
    }
    #[derive(Deserialize)]
    struct Jwk {
        kid: String,
        #[allow(dead_code)]
        kty: String,
        n: String,
        e: String,
    }

    let jwks: Jwks = client::get(jwks_url)
        .accept_json()
        .ensure_successful()
        .await?
        .json()?;
    let key = jwks
        .keys
        .iter()
        .find(|key| key.kid == kid)
        .ok_or_else(|| Error::provider("JWKS tidak punya kunci untuk ID token ini"))?;

    let n = URL_SAFE_NO_PAD
        .decode(&key.n)
        .map_err(|_| Error::provider("kunci JWKS tidak bisa dibaca"))?;
    let e = URL_SAFE_NO_PAD
        .decode(&key.e)
        .map_err(|_| Error::provider("kunci JWKS tidak bisa dibaca"))?;
    let public_key = RsaPublicKey::new(BigUint::from_bytes_be(&n), BigUint::from_bytes_be(&e))
        .map_err(|_| Error::provider("kunci JWKS tidak bisa dibaca"))?;
    let signature_bytes = URL_SAFE_NO_PAD
        .decode(signature)
        .map_err(|_| Error::provider("signature ID token tidak bisa dibaca"))?;
    let signature = Signature::try_from(signature_bytes.as_slice())
        .map_err(|_| Error::provider("signature ID token tidak bisa dibaca"))?;
    VerifyingKey::<Sha256>::new(public_key)
        .verify(format!("{header}.{payload}").as_bytes(), &signature)
        .map_err(|_| Error::provider("signature ID token tidak cocok"))?;

    let claims = decode_json_part(payload)?;
    check_claims(&claims, expected_issuer, expected_audience)?;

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

/// Cek `iss`, `aud`, `exp` pada klaim. Dipakai juga oleh Apple, yang
/// tokennya datang langsung dari endpoint token lewat TLS (signature
/// tidak perlu diverifikasi lagi di situ).
pub fn check_claims(
    claims: &Value,
    expected_issuer: &str,
    expected_audience: &str,
) -> Result<(), Error> {
    if claims.get("iss").and_then(Value::as_str) != Some(expected_issuer) {
        return Err(Error::provider("ID token dari issuer yang salah"));
    }
    let audience_ok = match claims.get("aud") {
        Some(Value::String(aud)) => aud == expected_audience,
        Some(Value::Array(auds)) => auds
            .iter()
            .any(|aud| aud.as_str() == Some(expected_audience)),
        _ => false,
    };
    if !audience_ok {
        return Err(Error::provider("ID token bukan untuk aplikasi ini"));
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    if claims
        .get("exp")
        .and_then(Value::as_i64)
        .is_some_and(|exp| exp <= now)
    {
        return Err(Error::provider("ID token sudah kedaluwarsa"));
    }

    Ok(())
}
