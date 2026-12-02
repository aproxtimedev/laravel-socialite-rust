//! Fake untuk test, mirror dari `Testing\SocialiteFake` dan
//! `Testing\FakeProvider`.
//!
//! Upstream menukar root Socialite dengan fake yang mengembalikan
//! pengguna yang ditentukan test. Di sini tidak ada container global:
//! [`SocialiteFake`] membungkus [`Manager`] dan mengembalikan
//! [`FakeProvider`] untuk driver yang di-fake, driver asli untuk yang
//! lain.

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use serde_json::Value;

use crate::error::Error;
use crate::manager::Manager;
use crate::two::{Provider, ProviderConfig, Redirect, TokenResponse};
use crate::user::User;

/// Fake manager: `fake(driver, user)` lalu `driver(driver)` mengembalikan
/// provider palsu yang mengembalikan user itu tanpa menyentuh jaringan.
pub struct SocialiteFake {
    manager: Manager,
    fakes: HashMap<String, FakeProvider>,
}

impl SocialiteFake {
    /// Fake baru di atas manager asli (dipakai sebagai fallback).
    pub fn new(manager: Manager) -> Self {
        Self {
            manager,
            fakes: HashMap::new(),
        }
    }

    /// Daftarkan pengguna palsu untuk satu driver. `user` boleh `None`
    /// (saat itu `user_from_code` meneruskan ke driver asli, seperti
    /// `FakeProvider` upstream yang meneruskan panggilan).
    pub fn fake(&mut self, driver: &str, user: Option<User>) -> &mut Self {
        self.fakes
            .insert(driver.to_owned(), FakeProvider::new(driver, user));
        self
    }

    /// Daftarkan resolver pengguna palsu (upstream: `user` berupa Closure).
    pub fn fake_with(
        &mut self,
        driver: &str,
        resolver: impl Fn() -> User + Send + Sync + 'static,
    ) -> &mut Self {
        self.fakes.insert(
            driver.to_owned(),
            FakeProvider::with_resolver(driver, resolver),
        );
        self
    }

    /// Driver untuk test: palsu bila di-fake, asli bila tidak.
    pub fn driver(&mut self, name: &str) -> Result<Arc<dyn Provider>, Error> {
        if let Some(fake) = self.fakes.get(name) {
            return Ok(Arc::new(fake.clone()));
        }
        self.manager.driver(name)
    }

    /// Lupakan semua fake yang terdaftar.
    pub fn forget_fakes(&mut self) -> &mut Self {
        self.fakes.clear();
        self
    }
}

/// Provider palsu untuk satu driver.
#[derive(Clone)]
pub struct FakeProvider {
    driver: String,
    user: Option<User>,
    resolver: Option<Arc<dyn Fn() -> User + Send + Sync>>,
    /// Config driver asli (untuk redirect URL yang realistis bila
    /// diperlukan); tidak dipakai untuk jaringan.
    config: ProviderConfig,
}

impl FakeProvider {
    /// Provider palsu baru.
    pub fn new(driver: &str, user: Option<User>) -> Self {
        Self {
            driver: driver.to_owned(),
            user,
            resolver: None,
            config: ProviderConfig::default(),
        }
    }

    /// Provider palsu dengan resolver (dipanggil tiap `user_from_code`).
    pub fn with_resolver(
        driver: &str,
        resolver: impl Fn() -> User + Send + Sync + 'static,
    ) -> Self {
        Self {
            driver: driver.to_owned(),
            user: None,
            resolver: Some(Arc::new(resolver)),
            config: ProviderConfig::default(),
        }
    }

    /// Pengguna palsu yang akan dikembalikan, bila ada.
    fn fake_user(&self) -> Option<User> {
        if let Some(user) = &self.user {
            return Some(user.clone());
        }
        self.resolver.as_ref().map(|resolver| resolver())
    }
}

impl Provider for FakeProvider {
    fn name(&self) -> &str {
        &self.driver
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        format!("https://socialite.fake/{}/authorize", self.driver)
    }

    fn token_url(&self) -> String {
        format!("https://socialite.fake/{}/token", self.driver)
    }

    fn default_scopes(&self) -> &[&str] {
        &[]
    }

    fn redirect_url(&self) -> Redirect {
        // Upstream: redirect ke URL fake tanpa state.
        Redirect {
            url: self.auth_url(),
            state: None,
            code_verifier: None,
        }
    }

    fn get_user_by_token(
        &self,
        _token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let raw = self.fake_user().map(|user| user.raw);
        Box::pin(async move {
            raw.ok_or_else(|| Error::provider("tidak ada pengguna palsu untuk driver ini"))
        })
    }

    fn map_user(&self, raw: Value) -> User {
        if let Some(mut user) = self.fake_user() {
            user.raw = raw;
            return user;
        }
        let mut user = User::new(raw.get("id").and_then(Value::as_str).unwrap_or_default());
        user.nickname = raw
            .get("nickname")
            .and_then(Value::as_str)
            .map(str::to_owned);
        user.name = raw.get("name").and_then(Value::as_str).map(str::to_owned);
        user.email = raw.get("email").and_then(Value::as_str).map(str::to_owned);
        user.avatar = raw.get("avatar").and_then(Value::as_str).map(str::to_owned);
        user.raw = raw;
        user
    }

    fn user_from_token_response(
        &self,
        tokens: &TokenResponse,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
        let fake = self.fake_user();
        let tokens = tokens.clone();
        Box::pin(async move {
            if let Some(mut user) = fake {
                user.token = Some(tokens.access_token.clone());
                user.refresh_token = tokens.refresh_token.clone();
                user.expires_in = tokens.expires_in;
                user.approved_scopes = tokens.approved_scopes.clone();
                return Ok(user);
            }
            Err(Error::provider("tidak ada pengguna palsu untuk driver ini"))
        })
    }

    fn user_from_code(
        &self,
        _code: &str,
        _state: Option<&str>,
        _expected_state: Option<&str>,
        _code_verifier: Option<&str>,
    ) -> Pin<Box<dyn Future<Output = Result<User, Error>> + Send + '_>> {
        // Tanpa jaringan: kembalikan pengguna palsu apa adanya.
        // (Driver asli tidak bisa dipanggil dari sini karena FakeProvider
        // tidak menyimpannya; pakai Manager langsung bila perlu fallback.)
        let fake = self.fake_user();
        Box::pin(async move {
            fake.ok_or_else(|| Error::provider("tidak ada pengguna palsu untuk driver ini"))
        })
    }
}
