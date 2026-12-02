//! Manager driver, mirror dari `SocialiteManager`.
//!
//! Upstream membaca config dari `services.<driver>` (`client_id`,
//! `client_secret`, `redirect`, `scopes`). Di sini config dibaca dari
//! section [`SocialiteConfig`] (satu struct `Section` dengan env per
//! provider, seperti `services.rs` di app), atau dari [`ProviderConfig`]
//! yang dibuat langsung di kode.
//!
//! Nama driver yang dikenal: `google`, `github`, `facebook`, `gitlab`,
//! `bitbucket`, `linkedin`, `linkedin-openid`, `slack`, `slack-openid`,
//! `twitch`, `twitter` (OAuth2), `twitter-oauth-2`, `x`, `apple`.
//!
//! Perbedaan dari upstream: `driver("twitter")` di sini mengembalikan
//! driver OAuth2 (`Two\TwitterProvider`), bukan OAuth1. OAuth1 Twitter
//! tersedia lewat [`Manager::twitter_oauth1`] /
//! [`Manager::driver_one`] — alurnya (kredensial sementara + verifier)
//! memang tidak muat di return type `driver()` yang sama.

use std::collections::HashMap;
use std::sync::Arc;

use laravel::config::Section;

use crate::contracts::FactoryContract;
use crate::error::Error;
use crate::one::twitter::TwitterOneProvider;
use crate::two::Provider;
use crate::two::ProviderConfig;
use crate::two::apple::AppleProvider;
use crate::two::bitbucket::BitbucketProvider;
use crate::two::facebook::FacebookProvider;
use crate::two::github::GithubProvider;
use crate::two::gitlab::GitlabProvider;
use crate::two::google::GoogleProvider;
use crate::two::linkedin::{LinkedInOpenIdProvider, LinkedInProvider};
use crate::two::slack::{SlackOpenIdProvider, SlackProvider};
use crate::two::twitch::TwitchProvider;
use crate::two::twitter::{TwitterProvider, XProvider};

/// Config semua driver Socialite, dibaca dari environment.
/// Satu field per kunci, mengikuti konvensi env framework
/// (`GOOGLE_CLIENT_ID`, `GOOGLE_REDIRECT_URI`, dst).
/// Derive `Section` sudah menghasilkan `impl Default` (semua field
/// `Option`), jadi `Default` tidak ditulis sendiri.
#[derive(Debug, Clone, Section)]
pub struct SocialiteConfig {
    #[env("GOOGLE_CLIENT_ID")]
    pub google_client_id: Option<String>,
    #[env("GOOGLE_CLIENT_SECRET")]
    pub google_client_secret: Option<String>,
    #[env("GOOGLE_REDIRECT_URI")]
    pub google_redirect_uri: Option<String>,
    /// Audience tambahan untuk verifikasi ID token Google (dipisah koma),
    /// mis. client ID Android + iOS. `GOOGLE_CLIENT_ID` selalu diterima.
    #[env("GOOGLE_AUDIENCES")]
    pub google_audiences: Option<String>,

    #[env("GITHUB_CLIENT_ID")]
    pub github_client_id: Option<String>,
    #[env("GITHUB_CLIENT_SECRET")]
    pub github_client_secret: Option<String>,
    #[env("GITHUB_REDIRECT_URI")]
    pub github_redirect_uri: Option<String>,

    #[env("FACEBOOK_CLIENT_ID")]
    pub facebook_client_id: Option<String>,
    #[env("FACEBOOK_CLIENT_SECRET")]
    pub facebook_client_secret: Option<String>,
    #[env("FACEBOOK_REDIRECT_URI")]
    pub facebook_redirect_uri: Option<String>,
    /// Audience tambahan untuk verifikasi ID token Facebook (dipisah koma).
    #[env("FACEBOOK_AUDIENCES")]
    pub facebook_audiences: Option<String>,

    #[env("GITLAB_CLIENT_ID")]
    pub gitlab_client_id: Option<String>,
    #[env("GITLAB_CLIENT_SECRET")]
    pub gitlab_client_secret: Option<String>,
    #[env("GITLAB_REDIRECT_URI")]
    pub gitlab_redirect_uri: Option<String>,
    #[env("GITLAB_HOST")]
    pub gitlab_host: Option<String>,

    #[env("BITBUCKET_CLIENT_ID")]
    pub bitbucket_client_id: Option<String>,
    #[env("BITBUCKET_CLIENT_SECRET")]
    pub bitbucket_client_secret: Option<String>,
    #[env("BITBUCKET_REDIRECT_URI")]
    pub bitbucket_redirect_uri: Option<String>,

    #[env("LINKEDIN_CLIENT_ID")]
    pub linkedin_client_id: Option<String>,
    #[env("LINKEDIN_CLIENT_SECRET")]
    pub linkedin_client_secret: Option<String>,
    #[env("LINKEDIN_REDIRECT_URI")]
    pub linkedin_redirect_uri: Option<String>,

    #[env("LINKEDIN_OPENID_CLIENT_ID")]
    pub linkedin_openid_client_id: Option<String>,
    #[env("LINKEDIN_OPENID_CLIENT_SECRET")]
    pub linkedin_openid_client_secret: Option<String>,
    #[env("LINKEDIN_OPENID_REDIRECT_URI")]
    pub linkedin_openid_redirect_uri: Option<String>,

    #[env("SLACK_CLIENT_ID")]
    pub slack_client_id: Option<String>,
    #[env("SLACK_CLIENT_SECRET")]
    pub slack_client_secret: Option<String>,
    #[env("SLACK_REDIRECT_URI")]
    pub slack_redirect_uri: Option<String>,

    #[env("SLACK_OPENID_CLIENT_ID")]
    pub slack_openid_client_id: Option<String>,
    #[env("SLACK_OPENID_CLIENT_SECRET")]
    pub slack_openid_client_secret: Option<String>,
    #[env("SLACK_OPENID_REDIRECT_URI")]
    pub slack_openid_redirect_uri: Option<String>,

    #[env("TWITCH_CLIENT_ID")]
    pub twitch_client_id: Option<String>,
    #[env("TWITCH_CLIENT_SECRET")]
    pub twitch_client_secret: Option<String>,
    #[env("TWITCH_REDIRECT_URI")]
    pub twitch_redirect_uri: Option<String>,

    #[env("TWITTER_CLIENT_ID")]
    pub twitter_client_id: Option<String>,
    #[env("TWITTER_CLIENT_SECRET")]
    pub twitter_client_secret: Option<String>,
    #[env("TWITTER_REDIRECT_URI")]
    pub twitter_redirect_uri: Option<String>,

    #[env("TWITTER_OAUTH_2_CLIENT_ID")]
    pub twitter_oauth_2_client_id: Option<String>,
    #[env("TWITTER_OAUTH_2_CLIENT_SECRET")]
    pub twitter_oauth_2_client_secret: Option<String>,
    #[env("TWITTER_OAUTH_2_REDIRECT_URI")]
    pub twitter_oauth_2_redirect_uri: Option<String>,

    #[env("X_CLIENT_ID")]
    pub x_client_id: Option<String>,
    #[env("X_CLIENT_SECRET")]
    pub x_client_secret: Option<String>,
    #[env("X_REDIRECT_URI")]
    pub x_redirect_uri: Option<String>,

    #[env("X_OAUTH_2_CLIENT_ID")]
    pub x_oauth_2_client_id: Option<String>,
    #[env("X_OAUTH_2_CLIENT_SECRET")]
    pub x_oauth_2_client_secret: Option<String>,
    #[env("X_OAUTH_2_REDIRECT_URI")]
    pub x_oauth_2_redirect_uri: Option<String>,

    #[env("APPLE_CLIENT_ID")]
    pub apple_client_id: Option<String>,
    #[env("APPLE_CLIENT_SECRET")]
    pub apple_client_secret: Option<String>,
    #[env("APPLE_REDIRECT_URI")]
    pub apple_redirect_uri: Option<String>,
    /// Audience tambahan untuk verifikasi ID token Apple (dipisah koma),
    /// mis. Services ID bila aplikasi juga login lewat web Android.
    /// `APPLE_CLIENT_ID` (bundle ID iOS) selalu diterima.
    #[env("APPLE_AUDIENCES")]
    pub apple_audiences: Option<String>,
}

/// Factory driver kustom (upstream: `extend()`).
pub type CustomFactory =
    Box<dyn Fn(&ProviderConfig) -> Result<Arc<dyn Provider>, Error> + Send + Sync>;

/// Manager driver Socialite.
pub struct Manager {
    config: SocialiteConfig,
    resolved: HashMap<String, Arc<dyn Provider>>,
    custom: HashMap<String, CustomFactory>,
}

impl Manager {
    /// Manager baru dari section config (biasanya `Section<SocialiteConfig>`
    /// dari handler, atau `laravel::config().section::<SocialiteConfig>()`).
    pub fn new(config: SocialiteConfig) -> Self {
        Self {
            config,
            resolved: HashMap::new(),
            custom: HashMap::new(),
        }
    }

    /// Manager baru tanpa config (driver dibuat dari `ProviderConfig`
    /// eksplisit lewat `build_provider` / `extend`).
    pub fn empty() -> Self {
        Self::new(SocialiteConfig::default())
    }

    /// Ambil driver dari namanya, dibuat dari config bila belum ada
    /// (upstream: `driver()` / `with()`).
    pub fn driver(&mut self, name: &str) -> Result<Arc<dyn Provider>, Error> {
        if let Some(factory) = self.custom.get(name) {
            let config = self.config_for(name)?;
            return factory(&config);
        }
        if let Some(driver) = self.resolved.get(name) {
            return Ok(driver.clone());
        }
        let config = self.config_for(name)?;
        let driver = self.build_provider(name, config)?;
        self.resolved.insert(name.to_owned(), driver.clone());
        Ok(driver)
    }

    /// Alias `driver()` (upstream: `with()`).
    pub fn with(&mut self, name: &str) -> Result<Arc<dyn Provider>, Error> {
        self.driver(name)
    }

    /// Driver Twitter OAuth1 (upstream: driver `twitter` default).
    pub fn twitter_oauth1(&self) -> Result<TwitterOneProvider, Error> {
        let config = self.config_for("twitter")?;
        Ok(TwitterOneProvider::from_config(config))
    }

    /// Driver OAuth1 dari namanya (saat ini hanya `twitter`).
    pub fn driver_one(&self, name: &str) -> Result<TwitterOneProvider, Error> {
        match name {
            "twitter" => self.twitter_oauth1(),
            _ => Err(Error::UnknownDriver(name.to_owned())),
        }
    }

    /// Bangun driver dari nama + config eksplisit, tanpa cache
    /// (upstream: `buildProvider()`). Kunci wajib yang kosong
    /// menghasilkan `MissingConfiguration`. GitLab memakai `GITLAB_HOST`
    /// dari section bila diisi.
    pub fn build_provider(
        &self,
        name: &str,
        config: ProviderConfig,
    ) -> Result<Arc<dyn Provider>, Error> {
        let missing = config.missing_keys();
        if !missing.is_empty() {
            return Err(Error::MissingConfiguration {
                provider: name.to_owned(),
                keys: missing.join(", "),
            });
        }
        self.build_provider_unchecked(name, config)
    }

    /// Bangun driver dari nama + config eksplisit, tanpa mengecek kunci
    /// wajib dan tanpa cache. Dipakai [`Manager::verifier`] (alur mobile
    /// yang hanya memverifikasi ID token) — untuk alur web biasa pakai
    /// [`Manager::build_provider`] supaya `client_secret` dan
    /// `redirect_url` yang kosong ketahuan sejak awal.
    pub fn build_provider_unchecked(
        &self,
        name: &str,
        config: ProviderConfig,
    ) -> Result<Arc<dyn Provider>, Error> {
        let driver: Arc<dyn Provider> = match name {
            "google" => Arc::new(GoogleProvider::from_config(config)),
            "github" => Arc::new(GithubProvider::from_config(config)),
            "facebook" => Arc::new(FacebookProvider::from_config(config)),
            "gitlab" => {
                let mut provider = GitlabProvider::from_config(config);
                if let Some(host) = self.gitlab_host() {
                    provider.set_host(host);
                }
                Arc::new(provider)
            }
            "bitbucket" => Arc::new(BitbucketProvider::from_config(config)),
            "linkedin" => Arc::new(LinkedInProvider::from_config(config)),
            "linkedin-openid" => Arc::new(LinkedInOpenIdProvider::from_config(config)),
            "slack" => Arc::new(SlackProvider::from_config(config)),
            "slack-openid" => Arc::new(SlackOpenIdProvider::from_config(config)),
            "twitch" => Arc::new(TwitchProvider::from_config(config)),
            "twitter" | "twitter-oauth-2" => Arc::new(TwitterProvider::from_config(config)),
            "x" => Arc::new(XProvider::from_config(config)),
            "apple" => Arc::new(AppleProvider::from_config(config)),
            _ => return Err(Error::UnknownDriver(name.to_owned())),
        };
        Ok(driver)
    }

    /// Driver hanya untuk verifikasi ID token (alur mobile): cukup
    /// `client_id` (+ audience tambahan di `audiences`).
    /// `client_secret` dan `redirect_url` tidak dipakai di jalur ini dan
    /// tidak dicek — secret Apple berupa JWT yang harus diperbarui tiap
    /// ≤6 bulan, jadi alur mobile tidak seharusnya bergantung padanya.
    /// Driver ini tidak di-cache: tiap panggilan membangun driver baru,
    /// supaya tidak tertukar dengan driver web dari [`Manager::driver`].
    /// `client_id` yang kosong tetap error (`MissingConfiguration`).
    pub fn verifier(
        &self,
        name: &str,
        client_id: &str,
        audiences: &[&str],
    ) -> Result<Arc<dyn Provider>, Error> {
        if client_id.is_empty() {
            return Err(Error::MissingConfiguration {
                provider: name.to_owned(),
                keys: "client_id".to_owned(),
            });
        }
        let mut config = ProviderConfig::new(client_id, "", "");
        config.audiences = audiences.iter().map(|aud| (*aud).to_owned()).collect();
        // Verifier hanya menerima ID token (JWT) — access token
        // ditolak, supaya token aplikasi lain tidak bisa dipakai login.
        config.id_token_only = true;
        self.build_provider_unchecked(name, config)
    }

    /// Daftarkan factory driver kustom (upstream: `extend()`).
    /// Factory kustom selalu menang atas driver bawaan dengan nama sama.
    pub fn extend(&mut self, name: &str, factory: CustomFactory) -> &mut Self {
        self.custom.insert(name.to_owned(), factory);
        self
    }

    /// Lupakan semua driver yang sudah dibuat (upstream:
    /// `forgetDrivers()`).
    pub fn forget_drivers(&mut self) -> &mut Self {
        self.resolved.clear();
        self
    }

    /// Lupakan satu driver yang sudah dibuat.
    pub fn forget_driver(&mut self, name: &str) -> &mut Self {
        self.resolved.remove(name);
        self
    }

    /// Config satu driver dari section, atau error bila driver tidak
    /// dikenal. GitLab memakai `GITLAB_HOST` bila diisi.
    pub fn config_for(&self, name: &str) -> Result<ProviderConfig, Error> {
        let config = &self.config;
        let get = |id: &Option<String>, secret: &Option<String>, redirect: &Option<String>| {
            ProviderConfig::new(
                id.clone().unwrap_or_default(),
                secret.clone().unwrap_or_default(),
                redirect.clone().unwrap_or_default(),
            )
        };
        let mut config = match name {
            "google" => get(
                &config.google_client_id,
                &config.google_client_secret,
                &config.google_redirect_uri,
            ),
            "github" => get(
                &config.github_client_id,
                &config.github_client_secret,
                &config.github_redirect_uri,
            ),
            "facebook" => get(
                &config.facebook_client_id,
                &config.facebook_client_secret,
                &config.facebook_redirect_uri,
            ),
            "gitlab" => get(
                &config.gitlab_client_id,
                &config.gitlab_client_secret,
                &config.gitlab_redirect_uri,
            ),
            "bitbucket" => get(
                &config.bitbucket_client_id,
                &config.bitbucket_client_secret,
                &config.bitbucket_redirect_uri,
            ),
            "linkedin" => get(
                &config.linkedin_client_id,
                &config.linkedin_client_secret,
                &config.linkedin_redirect_uri,
            ),
            "linkedin-openid" => get(
                &config.linkedin_openid_client_id,
                &config.linkedin_openid_client_secret,
                &config.linkedin_openid_redirect_uri,
            ),
            "slack" => get(
                &config.slack_client_id,
                &config.slack_client_secret,
                &config.slack_redirect_uri,
            ),
            "slack-openid" => get(
                &config.slack_openid_client_id,
                &config.slack_openid_client_secret,
                &config.slack_openid_redirect_uri,
            ),
            "twitch" => get(
                &config.twitch_client_id,
                &config.twitch_client_secret,
                &config.twitch_redirect_uri,
            ),
            "twitter" => get(
                &config.twitter_client_id,
                &config.twitter_client_secret,
                &config.twitter_redirect_uri,
            ),
            // Upstream: twitter-oauth-2 jatuh ke config twitter bila
            // config khususnya tidak ada.
            "twitter-oauth-2" => {
                if config.twitter_oauth_2_client_id.is_some() {
                    get(
                        &config.twitter_oauth_2_client_id,
                        &config.twitter_oauth_2_client_secret,
                        &config.twitter_oauth_2_redirect_uri,
                    )
                } else {
                    get(
                        &config.twitter_client_id,
                        &config.twitter_client_secret,
                        &config.twitter_redirect_uri,
                    )
                }
            }
            "x" => {
                if config.x_client_id.is_some() {
                    get(
                        &config.x_client_id,
                        &config.x_client_secret,
                        &config.x_redirect_uri,
                    )
                } else {
                    get(
                        &config.x_oauth_2_client_id,
                        &config.x_oauth_2_client_secret,
                        &config.x_oauth_2_redirect_uri,
                    )
                }
            }
            "apple" => get(
                &config.apple_client_id,
                &config.apple_client_secret,
                &config.apple_redirect_uri,
            ),
            _ => return Err(Error::UnknownDriver(name.to_owned())),
        };
        // Audience tambahan dari env (dipisah koma) untuk provider yang
        // memverifikasi ID token.
        match name {
            "google" => config.audiences = split_list(&self.config.google_audiences),
            "facebook" => config.audiences = split_list(&self.config.facebook_audiences),
            "apple" => config.audiences = split_list(&self.config.apple_audiences),
            _ => {}
        }
        Ok(config)
    }

    /// Host GitLab dari config (`GITLAB_HOST`), bila diisi.
    pub fn gitlab_host(&self) -> Option<&str> {
        self.config.gitlab_host.as_deref()
    }
}

/// Pecah daftar dipisah koma dari env menjadi `Vec<String>` (spasi
/// dirapikan, entri kosong dibuang).
fn split_list(value: &Option<String>) -> Vec<String> {
    value
        .as_deref()
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|part| !part.is_empty())
        .map(str::to_owned)
        .collect()
}

impl FactoryContract for Manager {
    fn driver(&mut self, driver: &str) -> Result<Arc<dyn Provider>, Error> {
        self.driver(driver)
    }
}
