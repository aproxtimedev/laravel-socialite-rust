//! Kontrak (trait) crate ini, mirror dari `Contracts/` upstream.
//!
//! - [`UserContract`] ← `Contracts\User` (getter profil).
//! - [`ProviderContract`] ← `Contracts\Provider` (`redirect` + `user`).
//!   Trait [`crate::two::Provider`] memperluas kontrak ini dengan
//!   seluruh alur OAuth2.
//! - [`FactoryContract`] ← `Contracts\Factory` (`driver()`).
//!   [`crate::Manager`] mengimplementasikannya.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value;

use crate::error::Error;
use crate::two::{Provider, Redirect};
use crate::user::User;

/// Kontrak pengguna: getter profil (upstream `Contracts\User`).
pub trait UserContract {
    /// ID unik pengguna di provider.
    fn get_id(&self) -> &str;
    /// Username/nickname pengguna.
    fn get_nickname(&self) -> Option<&str>;
    /// Nama lengkap pengguna.
    fn get_name(&self) -> Option<&str>;
    /// Alamat email pengguna.
    fn get_email(&self) -> Option<&str>;
    /// URL avatar pengguna.
    fn get_avatar(&self) -> Option<&str>;
    /// Seluruh respons mentah provider.
    fn get_raw(&self) -> &Value;
}

impl UserContract for User {
    fn get_id(&self) -> &str {
        &self.id
    }

    fn get_nickname(&self) -> Option<&str> {
        self.nickname.as_deref()
    }

    fn get_name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    fn get_email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    fn get_avatar(&self) -> Option<&str> {
        self.avatar.as_deref()
    }

    fn get_raw(&self) -> &Value {
        &self.raw
    }
}

/// Kontrak provider: redirect + ambil pengguna dari kode callback
/// (upstream `Contracts\Provider`).
pub trait ProviderContract: Send + Sync + 'static {
    /// Bangun authorize URL + state + PKCE verifier untuk satu login.
    fn redirect(&self) -> Redirect;

    /// Tukar kode callback menjadi pengguna (state dicek dulu).
    fn user_from_code(
        &self,
        code: &str,
        state: Option<&str>,
        expected_state: Option<&str>,
        code_verifier: Option<&str>,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>>;
}

/// Implementasi [`ProviderContract`] untuk satu provider konkret:
/// delegasi ke method yang sama di [`Provider`] (trait utama).
/// Dipakai semua provider bawaan + [`crate::testing::FakeProvider`],
/// supaya `Provider: ProviderContract` terpenuhi tanpa menulis
/// impl yang sama 14 kali.
macro_rules! impl_provider_contract {
    ($($t:path),* $(,)?) => {
        $(
            impl ProviderContract for $t {
                fn redirect(&self) -> Redirect {
                    <Self as Provider>::redirect(self)
                }

                fn user_from_code(
                    &self,
                    code: &str,
                    state: Option<&str>,
                    expected_state: Option<&str>,
                    code_verifier: Option<&str>,
                ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
                    <Self as Provider>::user_from_code(
                        self,
                        code,
                        state,
                        expected_state,
                        code_verifier,
                    )
                }
            }
        )*
    };
}

impl_provider_contract!(
    crate::two::google::GoogleProvider,
    crate::two::github::GithubProvider,
    crate::two::facebook::FacebookProvider,
    crate::two::gitlab::GitlabProvider,
    crate::two::bitbucket::BitbucketProvider,
    crate::two::linkedin::LinkedInProvider,
    crate::two::linkedin::LinkedInOpenIdProvider,
    crate::two::slack::SlackProvider,
    crate::two::slack::SlackOpenIdProvider,
    crate::two::twitch::TwitchProvider,
    crate::two::twitter::TwitterProvider,
    crate::two::twitter::XProvider,
    crate::two::apple::AppleProvider,
    crate::testing::FakeProvider,
);

/// Kontrak factory: ambil driver dari namanya (upstream
/// `Contracts\Factory`).
pub trait FactoryContract {
    /// Driver dengan nama itu, dibuat dari config bila belum ada.
    fn driver(&mut self, driver: &str) -> Result<Arc<dyn Provider>, Error>;
}
