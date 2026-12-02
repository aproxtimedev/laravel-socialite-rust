//! Error crate ini, mirror dari exception upstream.
//!
//! Upstream membedakan `InvalidStateException` (state callback tidak cocok),
//! `DriverMissingConfigurationException` (kunci config wajib tidak ada), dan
//! error HTTP/provider lainnya. Di Rust semuanya satu enum supaya bisa
//! di-`match` di test maupun di handler.

use thiserror::Error;

/// Error yang bisa muncul selama alur login social.
#[derive(Debug, Error)]
pub enum Error {
    /// State callback tidak cocok dengan yang disimpan saat redirect
    /// (atau tidak ada), sama seperti `Two\InvalidStateException`.
    #[error("state tidak cocok dengan yang diminta saat redirect")]
    InvalidState,

    /// Kunci config wajib untuk sebuah driver tidak ada, sama seperti
    /// `DriverMissingConfigurationException`.
    #[error("config [{keys}] belum diisi untuk provider [{provider}]")]
    MissingConfiguration {
        /// Nama provider, mis. `google`.
        provider: String,
        /// Kunci yang hilang, mis. `client_id, client_secret`.
        keys: String,
    },

    /// Driver tidak dikenal (nama tidak terdaftar di `Manager`).
    #[error("driver [{0}] tidak dikenal")]
    UnknownDriver(String),

    /// Callback OAuth1 tidak membawa `oauth_verifier`, sama seperti
    /// `One\MissingVerifierException`.
    #[error("permintaan OAuth1 tidak membawa oauth_verifier")]
    MissingVerifier,

    /// Kredensial sementara OAuth1 tidak ada (mis. session habis),
    /// sama seperti `One\MissingTemporaryCredentialsException`.
    #[error("kredensial sementara OAuth1 tidak ada")]
    MissingTemporaryCredentials,

    /// Provider menolak token/kode, atau responsenya tidak bisa dibaca.
    /// Pesan di sini tidak boleh menampilkan secret atau token.
    #[error("provider menolak permintaan: {0}")]
    Provider(String),

    /// Request HTTP ke provider gagal (jaringan, status non-2xx, body
    /// bukan JSON). Bungkus `laravel::http::client::Error`.
    #[error(transparent)]
    Http(#[from] laravel::http::client::Error),
}

impl Error {
    /// Helper untuk error provider dengan pesan statis.
    pub fn provider(message: impl Into<String>) -> Self {
        Self::Provider(message.into())
    }

    /// Apakah error ini berarti state callback tidak valid.
    pub fn is_invalid_state(&self) -> bool {
        matches!(self, Self::InvalidState)
    }
}
