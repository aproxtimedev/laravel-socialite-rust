//! Full rewrite of `laravel/socialite` for Laravel Rust.
//!
//! OAuth1 and OAuth2 login client: provider drivers, user mapping,
//! state handling, and a test fake — mirroring the upstream PHP package
//! (<https://github.com/laravel/socialite>), plus an Apple provider
//! (upstream Socialite core has none; Apple is covered here because the
//! app needs it).
//!
//! # Memakai dari app Laravel Rust
//!
//! ```ignore
//! use laravel_socialite::{Manager, SocialiteConfig};
//!
//! // Di handler: baca section config, buat manager, ambil driver.
//! let config = laravel::config().section::<SocialiteConfig>().clone();
//! let mut manager = Manager::new(config);
//! let driver = manager.driver("google")?;
//! let redirect = driver.redirect_url();
//! // Simpan redirect.state di session, lalu redirect pengguna ke redirect.url.
//! ```
//!
//! # Modul
//!
//! - [`two`] — OAuth2: trait [`two::Provider`] + semua driver
//!   (Google, GitHub, Facebook, GitLab, Bitbucket, LinkedIn,
//!   LinkedIn OpenID, Slack, Slack OpenID, Twitch, Twitter/X, Apple).
//! - [`one`] — OAuth1: Twitter.
//! - [`Manager`] — factory driver dari [`SocialiteConfig`].
//! - [`testing`] — [`testing::SocialiteFake`] untuk test.
//! - [`framework`] — jembatan ke `laravel::auth::social::Driver`.

pub mod contracts;
pub mod error;
pub mod framework;
pub mod jwt;
pub mod manager;
pub mod one;
pub mod testing;
pub mod token;
pub mod two;
pub mod user;

pub use contracts::{FactoryContract, ProviderContract, UserContract};
pub use error::Error;
pub use framework::{SocialDriver, register_drivers};
pub use jwt::clear_jwks_cache;
pub use manager::{Manager, SocialiteConfig};
pub use one::twitter::TwitterOneProvider;
pub use testing::{FakeProvider, SocialiteFake};
pub use token::Token;
pub use two::{Provider, ProviderConfig, Redirect, TokenResponse};
pub use user::User;
