//! Token hasil refresh, mirror dari `Two\Token`.
//!
//! Upstream menyimpan empat field apa adanya dari respons token provider.
//! `refresh_token` dan `expires_in` dibuat `Option` karena tidak semua
//! provider mengembalikannya di setiap respons.

/// Token hasil `refresh_token` (atau dari respons token biasa).
#[derive(Debug, Clone, Default)]
pub struct Token {
    /// Access token baru.
    pub token: String,
    /// Refresh token baru, bila provider memberikannya.
    pub refresh_token: Option<String>,
    /// Sisa masa berlaku access token dalam detik.
    pub expires_in: Option<i64>,
    /// Scope yang disetujui pengguna.
    pub approved_scopes: Vec<String>,
}

impl Token {
    /// Token baru dari keempat field upstream.
    pub fn new(
        token: impl Into<String>,
        refresh_token: Option<String>,
        expires_in: Option<i64>,
        approved_scopes: Vec<String>,
    ) -> Self {
        Self {
            token: token.into(),
            refresh_token,
            expires_in,
            approved_scopes,
        }
    }
}
