//! Test crate `laravel-socialite`: redirect URL, state, mapping user,
//! manager, fake, dan signature OAuth1.
//!
//! Test yang menyentuh jaringan memakai `client::fake()` di dalam scope
//! aplikasi (lihat `create_app`), jadi tidak ada request sungguhan.
//!
//! Test JWKS sengaja menahan `JWKS_TEST_LOCK` (std Mutex) melewati
//! `await` supaya cache JWKS global tidak dipakai silang antar test —
//! clippy `await_holding_lock` dimatikan untuk file ini karena itu
//! disengaja dan lock-nya hanya dipegang selama satu test.

#![allow(clippy::await_holding_lock)]

use laravel::http::client;
use laravel::{Application, config::Env};
use laravel_socialite::one::sign;
use laravel_socialite::two::apple::AppleProvider;
use laravel_socialite::two::facebook::FacebookProvider;
use laravel_socialite::two::github::GithubProvider;
use laravel_socialite::two::google::GoogleProvider;
use laravel_socialite::two::slack::SlackProvider;
use laravel_socialite::two::twitch::TwitchProvider;
use laravel_socialite::two::twitter::TwitterProvider;
use laravel_socialite::two::{Provider, ProviderConfig};
use laravel_socialite::{Error, Manager, SocialiteConfig, SocialiteFake, User};
use serde_json::json;

/// Aplikasi kosong untuk scope test (pola dari docs `client::fake`).
fn create_app() -> Application {
    Application::configure()
        .replace_env(Env::default())
        .create()
}

#[test]
fn google_redirect_url_has_expected_fields() {
    let provider =
        GoogleProvider::new("google-id", "google-secret", "https://example.com/callback");
    let redirect = provider.redirect_url();

    assert!(
        redirect
            .url
            .starts_with("https://accounts.google.com/o/oauth2/auth?")
    );
    assert!(redirect.url.contains("client_id=google-id"));
    assert!(
        redirect
            .url
            .contains("redirect_uri=https%3A%2F%2Fexample.com%2Fcallback")
    );
    assert!(redirect.url.contains("scope=openid%20profile%20email"));
    assert!(redirect.url.contains("response_type=code"));
    assert!(redirect.url.contains("state="));
    assert!(redirect.state.is_some());
    assert_eq!(redirect.state.as_ref().unwrap().len(), 40);
    assert!(redirect.code_verifier.is_none());
}

#[test]
fn twitter_redirect_url_uses_pkce() {
    let provider = TwitterProvider::new(
        "twitter-id",
        "twitter-secret",
        "https://example.com/callback",
    );
    let redirect = provider.redirect_url();

    assert!(redirect.url.contains("code_challenge="));
    assert!(redirect.url.contains("code_challenge_method=S256"));
    assert!(redirect.code_verifier.is_some());
    assert_eq!(redirect.code_verifier.as_ref().unwrap().len(), 96);
}

#[test]
fn apple_redirect_url_uses_form_post() {
    let provider = AppleProvider::new(
        "com.example.web",
        "apple-secret",
        "https://example.com/callback",
    );
    let redirect = provider.redirect_url();

    assert!(redirect.url.contains("response_mode=form_post"));
    assert!(redirect.url.contains("scope=name%20email"));
    assert!(redirect.url.contains("state="));
}

#[test]
fn slack_redirect_url_uses_user_scope() {
    let provider = SlackProvider::new("slack-id", "slack-secret", "https://example.com/callback");
    let redirect = provider.redirect_url();

    assert!(redirect.url.contains("user_scope=identity.basic"));
    assert!(redirect.url.contains("scope=&") || redirect.url.ends_with("scope="));
}

#[laravel::test(app = create_app)]
async fn state_mismatch_is_invalid_state(app: Application) {
    let _app = app;
    let provider =
        GoogleProvider::new("google-id", "google-secret", "https://example.com/callback");

    let error = provider
        .user_from_code(
            "some-code",
            Some("wrong-state"),
            Some("expected-state"),
            None,
        )
        .await
        .expect_err("state yang tidak cocok harus error");
    assert!(error.is_invalid_state());

    // Tanpa state yang diharapkan juga invalid.
    let error = provider
        .user_from_code("some-code", Some("state"), None, None)
        .await
        .expect_err("state yang hilang harus error");
    assert!(matches!(error, Error::InvalidState));
}

#[laravel::test(app = create_app)]
async fn google_user_from_code_maps_userinfo(app: Application) {
    let _app = app;
    let _http = client::fake()
        .with(
            "googleapis.com/oauth2/v4/token",
            json!({
                "access_token": "google-access-token",
                "refresh_token": "google-refresh-token",
                "expires_in": 3600,
                "scope": "openid profile email",
            }),
        )
        .with(
            // userinfo memakai query `?prettyPrint=false`, jadi pattern
            // butuh `*` di akhir (matcher harus cocok sampai akhir URL).
            "googleapis.com/oauth2/v3/userinfo*",
            json!({
                "sub": "google-123",
                "name": "Taylor Otwell",
                "given_name": "Taylor",
                "family_name": "Otwell",
                "picture": "https://example.com/avatar.jpg",
                "email": "taylor@laravel.com",
                "email_verified": true,
            }),
        );

    let provider =
        GoogleProvider::new("google-id", "google-secret", "https://example.com/callback");
    let redirect = provider.redirect_url();
    let user = provider
        .user_from_code(
            "auth-code",
            redirect.state.as_deref(),
            redirect.state.as_deref(),
            None,
        )
        .await
        .expect("login Google berhasil");

    assert_eq!(user.id, "google-123");
    assert_eq!(user.name.as_deref(), Some("Taylor Otwell"));
    assert_eq!(user.email.as_deref(), Some("taylor@laravel.com"));
    assert_eq!(user.verified_email(), Some("taylor@laravel.com"));
    assert_eq!(
        user.avatar.as_deref(),
        Some("https://example.com/avatar.jpg")
    );
    assert_eq!(user.token.as_deref(), Some("google-access-token"));
    assert_eq!(user.refresh_token.as_deref(), Some("google-refresh-token"));
    assert_eq!(user.expires_in, Some(3600));
    assert_eq!(user.approved_scopes, vec!["openid", "profile", "email"]);
}

#[laravel::test(app = create_app)]
async fn github_user_from_token_fetches_primary_email(app: Application) {
    let _app = app;
    let _http = client::fake()
        .with(
            "api.github.com/user",
            json!({
                "id": 42,
                "login": "taylorotwell",
                "node_id": "MDQ6VXNlcjQy",
                "name": "Taylor Otwell",
                "avatar_url": "https://example.com/avatar.jpg",
            }),
        )
        .with(
            "api.github.com/user/emails",
            json!([
                {"email": "old@example.com", "primary": false, "verified": true},
                {"email": "taylor@laravel.com", "primary": true, "verified": true},
            ]),
        );

    let provider =
        GithubProvider::new("github-id", "github-secret", "https://example.com/callback");
    let user = provider
        .user_from_token("github-token")
        .await
        .expect("login GitHub berhasil");

    assert_eq!(user.id, "42");
    assert_eq!(user.nickname.as_deref(), Some("taylorotwell"));
    assert_eq!(user.email.as_deref(), Some("taylor@laravel.com"));
    assert_eq!(user.verified_email(), Some("taylor@laravel.com"));
}

#[laravel::test(app = create_app)]
async fn apple_user_from_code_reads_id_token_claims(app: Application) {
    let _app = app;
    let _http = client::fake().with(
        "appleid.apple.com/auth/token",
        json!({
            "access_token": "apple-access-token",
            "token_type": "Bearer",
            "expires_in": 3600,
            "refresh_token": "apple-refresh-token",
            "id_token": fake_apple_id_token(),
        }),
    );

    let provider = AppleProvider::new(
        "com.example.web",
        "apple-secret",
        "https://example.com/callback",
    );
    let redirect = provider.redirect_url();
    let user = provider
        .user_from_code(
            "apple-code",
            redirect.state.as_deref(),
            redirect.state.as_deref(),
            None,
        )
        .await
        .expect("login Apple berhasil");

    assert_eq!(user.id, "apple-123");
    assert_eq!(
        user.email.as_deref(),
        Some("taylor@privaterelay.appleid.com")
    );
    assert_eq!(
        user.verified_email(),
        Some("taylor@privaterelay.appleid.com")
    );
    assert_eq!(user.token.as_deref(), Some("apple-access-token"));
}

/// ID token Apple palsu: klaim dicek (`iss`/`aud`/`exp`), signature
/// tidak diverifikasi di jalur token endpoint (lihat `two::apple`).
fn fake_apple_id_token() -> String {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let header = URL_SAFE_NO_PAD.encode(json!({ "alg": "RS256", "kid": "test-key" }).to_string());
    let payload = URL_SAFE_NO_PAD.encode(
        json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.web",
            "sub": "apple-123",
            "email": "taylor@privaterelay.appleid.com",
            "email_verified": true,
            "exp": 2_000_000_000,
        })
        .to_string(),
    );
    format!("{header}.{payload}.test-signature")
}

#[laravel::test(app = create_app)]
async fn twitch_user_mapping_unwraps_data(app: Application) {
    let _app = app;
    let _http = client::fake().with(
        "api.twitch.tv/helix/users",
        json!({
            "data": [{
                "id": "twitch-123",
                "display_name": "Taylor",
                "email": "taylor@laravel.com",
                "profile_image_url": "https://example.com/avatar.jpg",
            }],
        }),
    );

    let provider =
        TwitchProvider::new("twitch-id", "twitch-secret", "https://example.com/callback");
    let user = provider
        .user_from_token("twitch-token")
        .await
        .expect("login Twitch berhasil");

    assert_eq!(user.id, "twitch-123");
    assert_eq!(user.nickname.as_deref(), Some("Taylor"));
    assert_eq!(user.name.as_deref(), Some("Taylor"));
}

#[laravel::test(app = create_app)]
async fn slack_user_from_code_unwraps_authed_user(app: Application) {
    let _app = app;
    let _http = client::fake()
        .with(
            "slack.com/api/oauth.v2.access",
            json!({
                "ok": true,
                "authed_user": {
                    "id": "U123",
                    "access_token": "xoxp-slack-token",
                    "scope": "identity.basic,identity.email",
                },
            }),
        )
        .with(
            "slack.com/api/users.identity",
            json!({
                "ok": true,
                "user": {
                    "id": "U123",
                    "name": "Taylor Otwell",
                    "email": "taylor@laravel.com",
                    "image_512": "https://example.com/avatar.jpg",
                },
                "team": {"id": "T123"},
            }),
        );

    let provider = SlackProvider::new("slack-id", "slack-secret", "https://example.com/callback");
    let redirect = provider.redirect_url();
    let user = provider
        .user_from_code(
            "slack-code",
            redirect.state.as_deref(),
            redirect.state.as_deref(),
            None,
        )
        .await
        .expect("login Slack berhasil");

    assert_eq!(user.id, "U123");
    assert_eq!(user.name.as_deref(), Some("Taylor Otwell"));
    assert_eq!(user.email.as_deref(), Some("taylor@laravel.com"));
    assert_eq!(user.token.as_deref(), Some("xoxp-slack-token"));
    assert_eq!(
        user.get("organization_id").and_then(|value| value.as_str()),
        Some("T123")
    );
}

#[laravel::test(app = create_app)]
async fn facebook_user_from_token_uses_graph(app: Application) {
    let _app = app;
    let _http = client::fake().with(
        // Graph memakai query `access_token`/`fields`/`appsecret_proof`,
        // jadi pattern butuh `*` di akhir (lihat di atas).
        "graph.facebook.com/v23.0/me*",
        json!({
            "id": "facebook-123",
            "name": "Taylor Otwell",
            "email": "taylor@laravel.com",
            "picture": {"data": {"url": "https://example.com/avatar.jpg"}},
            "link": "https://facebook.com/taylor",
        }),
    );

    let provider = FacebookProvider::new(
        "facebook-id",
        "facebook-secret",
        "https://example.com/callback",
    );
    let user = provider
        .user_from_token("facebook-token")
        .await
        .expect("login Facebook berhasil");

    assert_eq!(user.id, "facebook-123");
    assert_eq!(user.email.as_deref(), Some("taylor@laravel.com"));
    assert_eq!(
        user.avatar.as_deref(),
        Some("https://example.com/avatar.jpg")
    );
    assert_eq!(
        user.get("profileUrl").and_then(|value| value.as_str()),
        Some("https://facebook.com/taylor")
    );
}

#[laravel::test(app = create_app)]
async fn refresh_token_falls_back_to_old_refresh_token(app: Application) {
    let _app = app;
    let _http = client::fake().with(
        "googleapis.com/oauth2/v4/token",
        json!({
            "access_token": "new-access-token",
            "expires_in": 3600,
        }),
    );

    let provider =
        GoogleProvider::new("google-id", "google-secret", "https://example.com/callback");
    let token = provider
        .refresh_token("old-refresh-token")
        .await
        .expect("refresh berhasil");

    assert_eq!(token.token, "new-access-token");
    assert_eq!(token.refresh_token.as_deref(), Some("old-refresh-token"));
    assert_eq!(token.expires_in, Some(3600));
}

#[test]
fn manager_build_provider_requires_config() {
    let empty = ProviderConfig::default();
    let error = Manager::empty()
        .build_provider("google", empty)
        .err()
        .expect("config kosong harus error");
    assert!(matches!(error, Error::MissingConfiguration { .. }));

    let error = Manager::empty()
        .build_provider(
            "tidak-ada",
            ProviderConfig::new("id", "secret", "https://example.com/callback"),
        )
        .err()
        .expect("driver tidak dikenal harus error");
    assert!(matches!(error, Error::UnknownDriver(_)));
}

#[test]
fn manager_driver_caches_and_forgets() {
    let config = SocialiteConfig {
        google_client_id: Some("google-id".to_owned()),
        google_client_secret: Some("google-secret".to_owned()),
        google_redirect_uri: Some("https://example.com/callback".to_owned()),
        ..Default::default()
    };

    let mut manager = Manager::new(config);
    let first = manager.driver("google").expect("driver google ada");
    let second = manager.driver("google").expect("driver google ada");
    assert!(std::sync::Arc::ptr_eq(&first, &second));

    manager.forget_drivers();
    let third = manager.driver("google").expect("driver google ada");
    assert!(!std::sync::Arc::ptr_eq(&first, &third));
}

#[test]
fn manager_extend_overrides_builtin_driver() {
    let mut manager = Manager::empty();
    manager.extend(
        "google",
        Box::new(|config| {
            Ok(
                std::sync::Arc::new(GoogleProvider::from_config(config.clone()))
                    as std::sync::Arc<dyn Provider>,
            )
        }),
    );

    let driver = manager
        .driver("google")
        .expect("driver google dari extend ada");
    assert_eq!(driver.name(), "google");
}

#[test]
fn fake_provider_returns_fake_user() {
    let mut fake = SocialiteFake::new(Manager::empty());
    fake.fake("google", Some(User::fake()));

    let driver = fake.driver("google").expect("driver fake ada");
    assert!(driver.redirect_url().url.contains("socialite.fake/google"));

    // user_from_code butuh runtime async: jalankan lewat __run.
    // Dua trait (Provider + ProviderContract) menyediakan method
    // dengan nama sama, jadi panggil lewat UFCS.
    let user =
        laravel::testing::__run(Provider::user_from_code(&*driver, "code", None, None, None));
    let user = user.expect("fake mengembalikan pengguna");
    assert_eq!(user.id, "123456789");
    assert_eq!(user.nickname.as_deref(), Some("testuser"));
}

#[test]
fn oauth1_signature_matches_rfc_5849_example() {
    // RFC 5849 §3.4.1.2: contoh signature HMAC-SHA1.
    let params = vec![
        ("file".to_owned(), "vacation.jpg".to_owned()),
        (
            "oauth_consumer_key".to_owned(),
            "dpf43f3p2l4k3l03".to_owned(),
        ),
        ("oauth_nonce".to_owned(), "kllo9940pd9333jh".to_owned()),
        ("oauth_signature_method".to_owned(), "HMAC-SHA1".to_owned()),
        ("oauth_timestamp".to_owned(), "1191242096".to_owned()),
        ("oauth_token".to_owned(), "nnch734d00sl2jdk".to_owned()),
        ("oauth_version".to_owned(), "1.0".to_owned()),
        ("size".to_owned(), "original".to_owned()),
    ];
    let signature = sign(
        "GET",
        "http://photos.example.net/photos",
        &params,
        "kd94hf93k423kf44",
        "pfkkdhi9sl3r4s00",
    );
    assert_eq!(signature, "tR3+Ty81lMeYAr/Fid0kMTYa/WM=");
}

/// --- Verifikasi ID token (perbaikan review 2026-12-02) ---
///
/// Test yang menyentuh JWKS memakai kunci RSA yang dibuat per test dan
/// JWKS palsu di URL yang sama, sementara cache JWKS bersifat global
/// (satu proses test). Supaya test tidak saling memakai cache, setiap
/// test JWKS mengunci [`JWKS_TEST_LOCK`] dan memanggil
/// `clear_jwks_cache()` dulu.
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rsa::pkcs1v15::SigningKey;
use rsa::sha2::Sha256;
use rsa::signature::{SignatureEncoding, Signer};
use rsa::traits::PublicKeyParts;
use rsa::{RsaPrivateKey, RsaPublicKey};

static JWKS_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Pasangan kunci RSA test + JWKS-nya.
struct TestKey {
    private: RsaPrivateKey,
    jwks: serde_json::Value,
    kid: String,
}

impl TestKey {
    fn generate() -> Self {
        Self::generate_with_kid("test-key")
    }

    fn generate_with_kid(kid: &str) -> Self {
        let private =
            RsaPrivateKey::new(&mut rand::rngs::OsRng, 2048).expect("kunci RSA test bisa dibuat");
        let public = RsaPublicKey::from(&private);
        let jwks = json!({
            "keys": [{
                "kty": "RSA",
                "kid": kid,
                "use": "sig",
                "alg": "RS256",
                "n": URL_SAFE_NO_PAD.encode(public.n().to_bytes_be()),
                "e": URL_SAFE_NO_PAD.encode(public.e().to_bytes_be()),
            }]
        });
        Self {
            private,
            jwks,
            kid: kid.to_owned(),
        }
    }

    /// Tandatangani JWT RS256 dengan header + klaim ini.
    fn sign(&self, header: serde_json::Value, claims: serde_json::Value) -> String {
        let signing_key = SigningKey::<Sha256>::new(self.private.clone());
        let header = URL_SAFE_NO_PAD.encode(header.to_string());
        let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
        let message = format!("{header}.{payload}");
        let signature = signing_key.sign(message.as_bytes());
        format!("{message}.{}", URL_SAFE_NO_PAD.encode(signature.to_bytes()))
    }
}

fn unix_now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("waktu sistem valid")
        .as_secs() as i64
}

fn jwt_header() -> serde_json::Value {
    jwt_header_with_kid("test-key")
}

fn jwt_header_with_kid(kid: &str) -> serde_json::Value {
    json!({ "alg": "RS256", "kid": kid, "typ": "JWT" })
}

fn google_claims(now: i64) -> serde_json::Value {
    json!({
        "iss": "https://accounts.google.com",
        "aud": "google-client-id",
        "sub": "google-123",
        "email": "taylor@laravel.com",
        "email_verified": true,
        "name": "Taylor",
        "exp": now + 3600,
        "iat": now,
    })
}

#[laravel::test(app = create_app)]
async fn google_jwt_accepts_issuer_without_https(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims["iss"] = json!("accounts.google.com");
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    let user = provider
        .user_from_token(&token)
        .await
        .expect("iss tanpa https:// diterima");
    assert_eq!(user.id, "google-123");
}

#[laravel::test(app = create_app)]
async fn google_jwt_accepts_second_audience(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims["aud"] = json!("ios-client-id");
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let mut config =
        ProviderConfig::new("google-client-id", "secret", "https://example.com/callback");
    config.audiences = vec!["ios-client-id".to_owned()];
    let provider = GoogleProvider::from_config(config);
    let user = provider
        .user_from_token(&token)
        .await
        .expect("aud kedua (iOS) diterima");
    assert_eq!(user.id, "google-123");
}

#[laravel::test(app = create_app)]
async fn google_jwt_rejects_wrong_audience(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims["aud"] = json!("aplikasi-lain");
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    assert!(provider.user_from_token(&token).await.is_err());
}

#[laravel::test(app = create_app)]
async fn google_jwt_rejects_missing_exp(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims.as_object_mut().unwrap().remove("exp");
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    assert!(provider.user_from_token(&token).await.is_err());
}

#[laravel::test(app = create_app)]
async fn google_jwt_accepts_exp_within_leeway(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims["exp"] = json!(unix_now() - 3);
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    provider
        .user_from_token(&token)
        .await
        .expect("exp 3 detik lalu masih dalam toleransi");
}

#[laravel::test(app = create_app)]
async fn google_jwt_rejects_expired_beyond_leeway(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims["exp"] = json!(unix_now() - 60);
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    assert!(provider.user_from_token(&token).await.is_err());
}

#[laravel::test(app = create_app)]
async fn google_jwt_rejects_future_iat(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims["iat"] = json!(unix_now() + 3600);
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    assert!(provider.user_from_token(&token).await.is_err());
}

#[laravel::test(app = create_app)]
async fn google_jwt_rejects_non_rs256_alg(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let token = key.sign(
        json!({ "alg": "HS256", "kid": "test-key", "typ": "JWT" }),
        google_claims(unix_now()),
    );
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    assert!(provider.user_from_token(&token).await.is_err());
}

#[laravel::test(app = create_app)]
async fn jwks_with_ec_key_is_ignored(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let token = key.sign(jwt_header(), google_claims(unix_now()));
    let mut jwks = key.jwks.clone();
    jwks["keys"].as_array_mut().unwrap().insert(
        0,
        json!({
            "kty": "EC", "kid": "ec-key", "use": "sig", "alg": "ES256",
            "crv": "P-256", "x": "abc", "y": "def",
        }),
    );
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", jwks);

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    provider
        .user_from_token(&token)
        .await
        .expect("kunci EC dilewati, kunci RSA tetap dipakai");
}

#[laravel::test(app = create_app)]
async fn jwks_is_cached_for_five_minutes(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let token = key.sign(jwt_header(), google_claims(unix_now()));
    let http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    provider
        .user_from_token(&token)
        .await
        .expect("login pertama berhasil");
    provider
        .user_from_token(&token)
        .await
        .expect("login kedua berhasil");
    let jwks_requests = http
        .sent()
        .into_iter()
        .filter(|request| request.url().contains("oauth2/v3/certs"))
        .count();
    assert_eq!(
        jwks_requests, 1,
        "JWKS seharusnya di-fetch sekali lalu di-cache"
    );
}

#[laravel::test(app = create_app)]
async fn apple_jwt_accepts_services_id_audience(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let now = unix_now();
    let token = key.sign(
        jwt_header(),
        json!({
            "iss": "https://appleid.apple.com",
            "aud": "com.example.services",
            "sub": "apple-123",
            "email": "taylor@privaterelay.appleid.com",
            "email_verified": true,
            "exp": now + 3600,
            "iat": now,
        }),
    );
    let _http = client::fake().with("appleid.apple.com/auth/keys", key.jwks.clone());

    let mut config =
        ProviderConfig::new("com.example.web", "secret", "https://example.com/callback");
    config.audiences = vec!["com.example.services".to_owned()];
    let provider = AppleProvider::from_config(config);
    let user = provider
        .user_from_token(&token)
        .await
        .expect("aud Services ID diterima");
    assert_eq!(user.id, "apple-123");
}

#[laravel::test(app = create_app)]
async fn check_claims_rejects_missing_exp(app: Application) {
    let _app = app;
    let claims = json!({
        "iss": "https://appleid.apple.com",
        "aud": "com.example.web",
        "sub": "apple-123",
    });
    assert!(
        laravel_socialite::jwt::check_claims(
            &claims,
            &["https://appleid.apple.com"],
            &["com.example.web"]
        )
        .is_err()
    );
}

#[laravel::test(app = create_app)]
async fn check_claims_accepts_audience_array(app: Application) {
    let _app = app;
    let claims = json!({
        "iss": "https://accounts.google.com",
        "aud": ["android-client-id", "ios-client-id"],
        "sub": "google-123",
        "exp": unix_now() + 3600,
    });
    assert!(
        laravel_socialite::jwt::check_claims(
            &claims,
            &["https://accounts.google.com", "accounts.google.com"],
            &["ios-client-id"]
        )
        .is_ok()
    );
}

#[laravel::test(app = create_app)]
async fn check_claims_rejects_future_nbf(app: Application) {
    let _app = app;
    let claims = json!({
        "iss": "https://accounts.google.com",
        "aud": "google-client-id",
        "sub": "google-123",
        "exp": unix_now() + 3600,
        "nbf": unix_now() + 3600,
    });
    assert!(
        laravel_socialite::jwt::check_claims(
            &claims,
            &["https://accounts.google.com"],
            &["google-client-id"]
        )
        .is_err()
    );
}

/// --- Putaran kedua review (2026-12-02): refetch saat rotasi kunci,
/// `kid` opsional, dan `Manager::verifier` untuk alur mobile ---

#[laravel::test(app = create_app)]
async fn google_jwt_refetches_jwks_when_kid_is_unknown(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let old_key = TestKey::generate_with_kid("test-key");
    let new_key = TestKey::generate_with_kid("test-key-2");
    let token = new_key.sign(jwt_header_with_kid(&new_key.kid), google_claims(unix_now()));
    // JWKS pertama hanya punya kunci lama; rotasi terjadi di antaranya.
    let http = client::fake().with(
        "googleapis.com/oauth2/v3/certs",
        client::sequence()
            .push(old_key.jwks.clone())
            .push(new_key.jwks.clone()),
    );

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    provider
        .user_from_token(&token)
        .await
        .expect("kid baru ditemukan setelah JWKS diambil ulang");
    let jwks_requests = http
        .sent()
        .into_iter()
        .filter(|request| request.url().contains("oauth2/v3/certs"))
        .count();
    assert_eq!(
        jwks_requests, 2,
        "JWKS diambil ulang sekali saat kid tidak ketemu"
    );
}

#[laravel::test(app = create_app)]
async fn google_jwt_rejects_unknown_kid_after_refetch(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let token = key.sign(
        jwt_header_with_kid("kid-yang-tidak-ada"),
        google_claims(unix_now()),
    );
    let http = client::fake().with(
        "googleapis.com/oauth2/v3/certs",
        client::sequence()
            .push(key.jwks.clone())
            .push(key.jwks.clone()),
    );

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    assert!(provider.user_from_token(&token).await.is_err());
    let jwks_requests = http
        .sent()
        .into_iter()
        .filter(|request| request.url().contains("oauth2/v3/certs"))
        .count();
    assert_eq!(
        jwks_requests, 2,
        "JWKS diambil ulang sekali sebelum menolak"
    );
}

#[laravel::test(app = create_app)]
async fn jwks_key_without_kid_is_ignored(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let other = TestKey::generate_with_kid("other-key");
    let token = key.sign(jwt_header(), google_claims(unix_now()));
    let mut jwks = key.jwks.clone();
    let mut entry = other.jwks["keys"][0].clone();
    entry.as_object_mut().unwrap().remove("kid");
    jwks["keys"].as_array_mut().unwrap().insert(0, entry);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", jwks);

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    provider
        .user_from_token(&token)
        .await
        .expect("entri tanpa kid dilewati, kunci RSA tetap dipakai");
}

#[laravel::test(app = create_app)]
async fn manager_verifier_needs_only_client_id(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let manager = Manager::empty();
    let driver = manager
        .verifier("google", "google-client-id", &["ios-client-id"])
        .expect("verifier dibuat tanpa client_secret/redirect_url");
    assert!(manager.verifier("google", "", &[]).is_err());
    assert!(Manager::empty().driver("google").is_err());

    let key = TestKey::generate();
    let mut claims = google_claims(unix_now());
    claims["aud"] = json!("ios-client-id");
    let token = key.sign(jwt_header(), claims);
    let _http = client::fake().with("googleapis.com/oauth2/v3/certs", key.jwks.clone());
    let user = driver
        .user_from_token(&token)
        .await
        .expect("verifier memverifikasi ID token");
    assert_eq!(user.id, "google-123");
}

/// --- Putaran ketiga review (2026-12-02): verifier hanya menerima ID
/// token, dan ambil-ulang JWKS dibatasi ---

#[laravel::test(app = create_app)]
async fn google_verifier_rejects_access_token(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    // Bila kode salah memanggil userinfo, fake ini akan mengembalikan
    // profil yang valid — jadi error di bawah membuktikan penolakan
    // terjadi sebelum request keluar.
    let http = client::fake().with(
        "googleapis.com/oauth2/v3/userinfo*",
        json!({
            "sub": "google-123",
            "email": "taylor@laravel.com",
            "verified_email": true,
            "name": "Taylor",
        }),
    );

    let manager = Manager::empty();
    let driver = manager
        .verifier("google", "google-client-id", &[])
        .expect("verifier dibuat");
    let error = driver
        .user_from_token("ya29.token-untuk-aplikasi-lain")
        .await
        .expect_err("access token ditolak verifier");
    assert!(format!("{error}").contains("ID token"));
    assert_eq!(
        http.sent()
            .into_iter()
            .filter(|request| request.url().contains("userinfo"))
            .count(),
        0,
        "userinfo tidak boleh dipanggil untuk access token"
    );
}

#[laravel::test(app = create_app)]
async fn google_driver_still_accepts_access_token(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    let _http = client::fake().with(
        "googleapis.com/oauth2/v3/userinfo*",
        json!({
            "sub": "google-123",
            "email": "taylor@laravel.com",
            "verified_email": true,
            "name": "Taylor",
        }),
    );

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    let user = provider
        .user_from_token("ya29.access-token-biasa")
        .await
        .expect("driver web tetap menerima access token via userinfo");
    assert_eq!(user.id, "google-123");
}

#[laravel::test(app = create_app)]
async fn facebook_verifier_rejects_access_token(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let http = client::fake().with(
        "graph.facebook.com/v20.0/me*",
        json!({ "id": "fb-123", "name": "Taylor", "email": "taylor@laravel.com" }),
    );

    let manager = Manager::empty();
    let driver = manager
        .verifier("facebook", "facebook-app-id", &[])
        .expect("verifier dibuat");
    assert!(
        driver
            .user_from_token("EAAC-token-aplikasi-lain")
            .await
            .is_err(),
        "access token Facebook ditolak verifier"
    );
    assert_eq!(
        http.sent()
            .into_iter()
            .filter(|request| request.url().contains("/me"))
            .count(),
        0,
        "Graph tidak boleh dipanggil untuk access token"
    );
}

#[laravel::test(app = create_app)]
async fn github_verifier_rejects_any_token(app: Application) {
    let _app = app;
    let manager = Manager::empty();
    let driver = manager
        .verifier("github", "github-client-id", &[])
        .expect("verifier dibuat");
    assert!(
        driver.user_from_token("ghp_token-apa-pun").await.is_err(),
        "GitHub tidak punya ID token, jadi verifier selalu menolak"
    );
}

#[laravel::test(app = create_app)]
async fn jwks_forced_refresh_is_rate_limited(app: Application) {
    let _app = app;
    let _lock = JWKS_TEST_LOCK.lock().unwrap();
    laravel_socialite::clear_jwks_cache();
    let key = TestKey::generate();
    let valid = key.sign(jwt_header(), google_claims(unix_now()));
    let http = client::fake().with(
        "googleapis.com/oauth2/v3/certs",
        client::sequence()
            .push(key.jwks.clone())
            .push(key.jwks.clone()),
    );

    let provider =
        GoogleProvider::new("google-client-id", "secret", "https://example.com/callback");
    provider
        .user_from_token(&valid)
        .await
        .expect("login pertama mengisi cache JWKS");

    // Dua token palsu dengan `kid` acak, berurutan — seperti banjir.
    for kid in ["kid-acak-1", "kid-acak-2"] {
        let fake = key.sign(jwt_header_with_kid(kid), google_claims(unix_now()));
        assert!(provider.user_from_token(&fake).await.is_err());
    }
    let jwks_requests = http
        .sent()
        .into_iter()
        .filter(|request| request.url().contains("oauth2/v3/certs"))
        .count();
    assert_eq!(
        jwks_requests, 2,
        "ambil-ulang paksa paling sering sekali per 30 detik: 1 awal + 1 paksa"
    );
}
