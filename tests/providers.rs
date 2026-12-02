//! Test crate `laravel-socialite`: redirect URL, state, mapping user,
//! manager, fake, dan signature OAuth1.
//!
//! Test yang menyentuh jaringan memakai `client::fake()` di dalam scope
//! aplikasi (lihat `create_app`), jadi tidak ada request sungguhan.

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
