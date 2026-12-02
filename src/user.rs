//! Pengguna yang dikembalikan provider, mirror dari `AbstractUser` +
//! `Two\User` (+ `One\User` untuk OAuth1).
//!
//! Upstream memakai properti publik dinamis (`$user`, `$attributes`,
//! ArrayAccess). Di Rust bentuknya satu struct dengan field publik:
//! `raw` menyimpan seluruh respons provider, `attributes` menyimpan
//! atribut tambahan hasil mapping (mis. `avatar_original`).

use std::collections::HashMap;

use serde_json::Value;

/// Pengguna dari provider social (OAuth2 maupun OAuth1).
#[derive(Debug, Clone, Default)]
pub struct User {
    /// ID unik pengguna di provider, tidak pernah berubah.
    pub id: String,
    /// Username/nickname, bila provider memberikannya.
    pub nickname: Option<String>,
    /// Nama lengkap pengguna.
    pub name: Option<String>,
    /// Alamat email pengguna.
    pub email: Option<String>,
    /// Apakah provider menyatakan email itu terverifikasi. Hanya bila
    /// `Some(true)` email boleh dipakai untuk me-link akun yang sudah
    /// ada — sama seperti `verified_email()` di modul social framework.
    pub email_verified: Option<bool>,
    /// URL avatar pengguna.
    pub avatar: Option<String>,
    /// Seluruh respons mentah provider, apa adanya.
    pub raw: Value,
    /// Atribut tambahan dari mapping (mis. `avatar_original`,
    /// `organization_id`, `profileUrl`).
    pub attributes: HashMap<String, Value>,
    /// Access token OAuth2.
    pub token: Option<String>,
    /// Refresh token OAuth2, bila provider memberikannya.
    pub refresh_token: Option<String>,
    /// Sisa masa berlaku access token dalam detik.
    pub expires_in: Option<i64>,
    /// Scope yang disetujui pengguna saat login.
    pub approved_scopes: Vec<String>,
    /// Secret token OAuth1 (hanya untuk driver OAuth1).
    pub token_secret: Option<String>,
}

impl User {
    /// Pengguna baru dengan `id` dari provider dan field lain kosong.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ..Self::default()
        }
    }

    /// Pengguna palsu untuk test, sama seperti `Two\User::fake()` di
    /// upstream (nilai default bisa diubah karena field-nya publik).
    pub fn fake() -> Self {
        Self {
            id: "123456789".to_owned(),
            nickname: Some("testuser".to_owned()),
            name: Some("Test User".to_owned()),
            email: Some("test@example.com".to_owned()),
            email_verified: Some(true),
            avatar: Some("https://example.com/avatar.jpg".to_owned()),
            raw: serde_json::json!({
                "id": "123456789",
                "nickname": "testuser",
                "name": "Test User",
                "email": "test@example.com",
                "avatar": "https://example.com/avatar.jpg",
            }),
            token: Some("fake-token".to_owned()),
            refresh_token: Some("fake-refresh-token".to_owned()),
            expires_in: Some(3600),
            approved_scopes: Vec::new(),
            ..Self::default()
        }
    }

    /// Email hanya bila provider menyatakan email itu terverifikasi.
    /// Dipakai untuk me-link akun yang sudah ada.
    pub fn verified_email(&self) -> Option<&str> {
        if self.email_verified == Some(true) {
            self.email.as_deref()
        } else {
            None
        }
    }

    /// Atribut tambahan dari mapping, mis. `avatar_original`.
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.attributes.get(key)
    }

    /// Satu nilai dari respons mentah provider.
    pub fn raw_get(&self, key: &str) -> Option<&Value> {
        self.raw.get(key)
    }
}

/// Helper kecil untuk membaca field string dari JSON provider.
pub(crate) fn string(value: &Value, key: &str) -> Option<String> {
    value.get(key)?.as_str().map(str::to_owned)
}

/// Sama seperti [`string`], tapi menerima angka juga (beberapa provider
/// mengirim ID sebagai angka).
pub(crate) fn string_or_number(value: &Value, key: &str) -> Option<String> {
    match value.get(key) {
        Some(Value::String(text)) => Some(text.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    }
}

/// Membaca field bertingkat `a.b.c` dari JSON provider.
pub(crate) fn nested_string(value: &Value, path: &str) -> Option<String> {
    let mut current = value;
    for key in path.split('.') {
        current = current.get(key)?;
    }
    current.as_str().map(str::to_owned)
}

/// Membaca boolean dari JSON provider (juga menerima string `"true"`).
pub(crate) fn boolean(value: &Value, key: &str) -> Option<bool> {
    match value.get(key) {
        Some(Value::Bool(flag)) => Some(*flag),
        Some(Value::String(text)) => Some(text == "true"),
        _ => None,
    }
}
