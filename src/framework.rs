//! Jembatan ke modul social bawaan framework (`laravel::auth::social`).
//!
//! Framework sudah menangani redirect, state, PKCE, dan tukar kode
//! untuk drivernya sendiri. [`SocialDriver`] membungkus satu
//! [`Provider`] crate ini menjadi `social::Driver`, supaya aplikasi bisa
//! memakai `social::redirect` / `social::user` dengan provider yang
//! tidak disediakan framework.
//!
//! Dua batasan framework yang perlu diketahui (bukan dari crate ini):
//!
//! - **Apple** tidak bisa didaftarkan di sini: framework membaca
//!   callback dari query string, sementara Apple wajib `form_post`.
//!   Pakai [`crate::two::apple::AppleProvider`] langsung (lihat README).
//! - **Twitter/X** tidak bisa didaftarkan di sini: framework mengirim
//!   client secret sebagai field form saat tukar kode, sementara
//!   Twitter/X mewajibkan HTTP Basic auth. Pakai provider crate ini
//!   langsung.
//! - Facebook tanpa client secret di bridge: `appsecret_proof` dilewati
//!   bila secret kosong (Graph tetap jalan).

use laravel::auth::social::{self, Driver, Email, Profile, Tokens};

use crate::manager::SocialiteConfig;
use crate::two::Provider;
use crate::two::ProviderConfig;
use crate::two::bitbucket::BitbucketProvider;
use crate::two::facebook::FacebookProvider;
use crate::two::github::GithubProvider;
use crate::two::gitlab::GitlabProvider;
use crate::two::google::GoogleProvider;
use crate::two::linkedin::{LinkedInOpenIdProvider, LinkedInProvider};
use crate::two::slack::{SlackOpenIdProvider, SlackProvider};
use crate::two::twitch::TwitchProvider;

/// Satu driver crate ini sebagai `social::Driver` framework.
pub struct SocialDriver<P: Provider> {
    provider: P,
    /// Scope efektif yang dihitung saat driver dibuat. Disimpan sebagai
    /// `&'static str` (di-leak sekali, driver hidup selama aplikasi)
    /// karena `Driver::scopes` mengembalikan slice yang dipinjam.
    /// Leak ini aman: factory driver dipanggil framework sekali saat
    /// aplikasi start (`Drivers::build` di `laravel::auth::social`),
    /// bukan per request — jadi hanya beberapa string pendek yang
    /// di-leak sekali seumur hidup aplikasi.
    scopes: Vec<&'static str>,
}

impl<P: Provider> SocialDriver<P> {
    /// Bungkus provider menjadi driver framework.
    pub fn new(provider: P) -> Self {
        let scopes = provider
            .effective_scopes()
            .into_iter()
            .map(|scope| Box::leak(scope.into_boxed_str()) as &'static str)
            .collect();
        Self { provider, scopes }
    }
}

impl<P: Provider> Driver for SocialDriver<P> {
    fn authorize_url(&self) -> String {
        self.provider.auth_url()
    }

    fn token_url(&self) -> String {
        self.provider.token_url()
    }

    fn scopes(&self) -> &[&str] {
        &self.scopes
    }

    async fn user(&self, tokens: &Tokens<'_>) -> Result<Profile, social::Error> {
        let raw = self
            .provider
            .get_user_by_token(tokens.access_token())
            .await
            .map_err(|error| social::Error::Provider(error.to_string()))?;
        let user = self.provider.map_user(raw);
        Ok(Profile {
            id: user.id,
            name: user.name,
            nickname: user.nickname,
            email: user.email.map(|address| Email {
                address,
                verified: user.email_verified.unwrap_or(false),
            }),
            avatar: user.avatar,
            raw: user.raw,
        })
    }
}

/// Daftarkan semua driver crate ini yang didukung framework ke
/// `app.social()` (dipanggil dari `with_services` di `src/app.rs`):
///
/// ```ignore
/// use laravel_socialite::register_drivers;
///
/// Application::configure().with_services(|app| {
///     register_drivers(app.social());
/// });
/// ```
///
/// Kredensial dibaca framework sendiri dari env per provider
/// (`GOOGLE_CLIENT_ID`, dst); driver di sini hanya memberi URL dan
/// cara membaca profil. Apple dan Twitter/X sengaja tidak didaftarkan
/// (lihat catatan modul).
pub fn register_drivers(drivers: &mut social::Drivers) {
    drivers.extend("google", |_| {
        SocialDriver::new(GoogleProvider::from_config(ProviderConfig::default()))
    });
    drivers.extend("github", |_| {
        SocialDriver::new(GithubProvider::from_config(ProviderConfig::default()))
    });
    drivers.extend("facebook", |_| {
        SocialDriver::new(FacebookProvider::from_config(ProviderConfig::default()))
    });
    drivers.extend("gitlab", |config| {
        let mut provider = GitlabProvider::from_config(ProviderConfig::default());
        if let Some(host) = &config.section::<SocialiteConfig>().gitlab_host {
            provider.set_host(host);
        }
        SocialDriver::new(provider)
    });
    drivers.extend("bitbucket", |_| {
        SocialDriver::new(BitbucketProvider::from_config(ProviderConfig::default()))
    });
    drivers.extend("linkedin", |_| {
        SocialDriver::new(LinkedInProvider::from_config(ProviderConfig::default()))
    });
    drivers.extend("linkedin-openid", |_| {
        SocialDriver::new(LinkedInOpenIdProvider::from_config(
            ProviderConfig::default(),
        ))
    });
    drivers.extend("slack", |_| {
        SocialDriver::new(SlackProvider::from_config(ProviderConfig::default()))
    });
    drivers.extend("slack-openid", |_| {
        SocialDriver::new(SlackOpenIdProvider::from_config(ProviderConfig::default()))
    });
    drivers.extend("twitch", |_| {
        SocialDriver::new(TwitchProvider::from_config(ProviderConfig::default()))
    });
}
