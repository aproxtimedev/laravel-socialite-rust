# laravel-socialite

Full rewrite of [`laravel/socialite`](https://github.com/laravel/socialite)
(PHP) for **Laravel Rust 0.1.4** — an OAuth1 and OAuth2 login client:
provider drivers, user mapping, state handling, and a test fake.

Upstream PHP package is mirrored as closely as Rust allows (see
[Differences from upstream](#differences-from-upstream)).

## Install

```toml
[dependencies]
laravel-socialite = { git = "https://github.com/aproxtimedev/laravel-socialite-rust" }
# or a local path during development:
# laravel-socialite = { path = "../laravel-socialite-rs" }
```

## Quick start (from a Laravel Rust app)

Register the config section once (e.g. in `src/config/services.rs`
or wherever the app's sections live):

```rust
use laravel_socialite::SocialiteConfig;

// Add SocialiteConfig to the app's section list, then fill in the env:
// GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REDIRECT_URI, ...
// (one *_CLIENT_ID / *_CLIENT_SECRET / *_REDIRECT_URI set per provider)
//
// Required: register the section in `src/app.rs`, because the framework
// only auto-discovers the app crate's own sections (not this crate's):
//
// ```rust
// Application::configure().with_config(|config, env| {
//     config.discover("laravel_socialite", env);
// })
// ```
//
// Without this, `section::<SocialiteConfig>()` fails with
// "the config section ... isn't set". The key uses underscores
// (`laravel_socialite`), which is this crate's `CARGO_CRATE_NAME`.
```

Redirect handler:

```rust
use laravel::http::Redirect;
use laravel_socialite::{Manager, SocialiteConfig};

pub async fn redirect() -> laravel::Result<Redirect> {
    let config = laravel::config().section::<SocialiteConfig>().clone();
    let mut manager = Manager::new(config);
    let driver = manager.driver("google")?;
    let redirect = driver.redirect_url();
    // Store in the session: redirect.state and redirect.code_verifier
    // (if present), then:
    Ok(Redirect::to(redirect.url))
}
```

Callback handler:

```rust
pub async fn callback(
    code: &str,
    state: &str,
    stored_state: Option<&str>,
    stored_verifier: Option<&str>,
) -> laravel::Result<Redirect> {
    let config = laravel::config().section::<SocialiteConfig>().clone();
    let mut manager = Manager::new(config);
    let driver = manager.driver("google")?;
    let user = driver
        .user_from_code(code, Some(state), stored_state, stored_verifier)
        .await?;
    // find_or_create from user.email / user.id, then log in.
    Ok(Redirect::to("/home"))
}
```

`user_from_code` returns `Err(Error::InvalidState)` when the callback
state does not match the stored one (upstream `InvalidStateException`).

## Providers

| Driver | OAuth | Default scopes | Notes |
|---|---|---|---|
| `google` | 2 | `openid profile email` | Userinfo via Google API; ID token verified against JWKS when present |
| `github` | 2 | `user:email` | Primary verified email fetched from `/user/emails` |
| `facebook` | 2 | `email` | Graph API v23.0; `appsecret_proof`; OIDC JWT path with JWKS + nonce |
| `gitlab` | 2 | `read_user` | Self-hosted via `GITLAB_HOST`; userinfo `/api/v3/user` (as upstream) |
| `bitbucket` | 2 | `email` | Basic auth on token exchange; email from `/2.0/user/emails` |
| `linkedin` | 2 | `r_liteprofile r_emailaddress` | Legacy API (deprecated by LinkedIn; use `linkedin-openid`) |
| `linkedin-openid` | 2 | `openid profile email` | OpenID Connect, userinfo endpoint |
| `slack` | 2 | `identity.basic identity.email` | `user_scope`; `authed_user` unwrapped; team id in `user["organization_id"]` |
| `slack-openid` | 2 | `openid email profile` | OpenID Connect |
| `twitch` | 2 | `user:read:email` | Helix `data[0]` unwrapped; `Client-Id` header |
| `twitter` | 2 | `users.read users.email tweet.read` | PKCE S256 by default; Basic auth; stateless `state="state"` quirk kept |
| `x` | 2 | same as `twitter` | Same as Twitter, `x.com` hosts |
| `apple` | 2 | `name email` | **Not in upstream core** — added (see below) |
| `twitter` (OAuth1) | 1 | — | Via `Manager::driver_one("twitter")` / `twitter_oauth1()` |

Environment variables per provider (all `Option`, read from the
`SocialiteConfig` section):

```
GOOGLE_CLIENT_ID / GOOGLE_CLIENT_SECRET / GOOGLE_REDIRECT_URI
GITHUB_CLIENT_ID / ...   FACEBOOK_...  GITLAB_... (+ GITLAB_HOST)
BITBUCKET_...  LINKEDIN_...  LINKEDIN_OPENID_...
SLACK_...  SLACK_OPENID_...  TWITCH_...
TWITTER_CLIENT_ID / TWITTER_CLIENT_SECRET / TWITTER_REDIRECT_URI
TWITTER_OAUTH_2_CLIENT_ID / ... (falls back to TWITTER_*)
X_CLIENT_ID / ... (falls back to X_OAUTH_2_*)
APPLE_CLIENT_ID / APPLE_CLIENT_SECRET / APPLE_REDIRECT_URI
GOOGLE_AUDIENCES / APPLE_AUDIENCES / FACEBOOK_AUDIENCES (comma-separated
extra audiences accepted when verifying ID tokens, e.g. the Android
client ID for Google or the Services ID for Apple)
```

### Apple (added provider)

Upstream Socialite core has no Apple provider. This crate adds one,
following the app's own `apple.rs`:

- `response_mode=form_post` — the callback is a **POST** with
  `code` + `state` in the form body (and `user` JSON on first login).
- `client_secret` is the **ES256 JWT** signed with the `.p8` key
  (header `kid` = Key ID; claims `iss` = Team ID, `sub` = client ID,
  `aud` = `https://appleid.apple.com`, `exp` max 6 months from `iat`).
- No userinfo endpoint: identity comes from the `id_token` claims
  (`sub`, `email`, `email_verified`). Name is only available from the
  first-login `user` JSON — use
  `AppleProvider::user_from_apple_callback(code, state, expected_state, first_login_user)`
  for that.

### Verifying ID tokens (mobile flow)

When the mobile app sends an ID token (Google/Apple `user_from_token`),
the token is verified against the provider's JWKS:

- **Multiple issuers/audiences** — Google accepts `iss`
  `https://accounts.google.com` and `accounts.google.com`; `aud`
  accepts the main client ID plus `<PROVIDER>_AUDIENCES` (e.g. Android
  + iOS client IDs for Google, bundle ID + Services ID for Apple).
- **JWKS is cached 5 minutes** per URL, so each login does not fetch
  keys again. If the token's `kid` is missing from the cache (the
  provider just rotated keys), the JWKS is fetched fresh once before
  the token is rejected — but at most once per 30 seconds per URL, so
  a flood of fake tokens with random `kid`s cannot force one outbound
  request per login attempt. `laravel_socialite::clear_jwks_cache()`
  empties the cache (use it in tests that fake JWKS, or on emergency
  key rotation).
- **`exp` is required**; tokens without it are rejected. Server clock
  skew is tolerated up to 5 seconds, and `iat`/`nbf` are checked when
  present. Non-RSA keys in a JWKS are skipped, and the header `alg`
  must be `RS256`.
- **ID tokens only for the mobile flow.** A driver built with
  `Manager::verifier` rejects access tokens: Google/Facebook access
  tokens are refused before any userinfo/Graph call, and providers
  without ID-token verification (GitHub, etc.) refuse every token.
  This matters because the userinfo/Graph path never checks the
  audience — a Google access token issued for any other app could
  otherwise be used to log in here (token substitution). The regular
  web driver from `Manager::driver` still accepts access tokens via
  userinfo, exactly like upstream `userFromToken`.

For the mobile flow, the driver does not need a client secret or a
redirect URL — only the client ID (plus extra audiences). Build it
with `Manager::verifier` instead of `Manager::driver` (the latter
requires all three keys via `missing_keys`):

```rust
let driver = manager.verifier("google", "android-client-id", &["ios-client-id"])?;
let user = driver.user_from_token(&id_token).await?;
```

`verifier` builds a fresh driver on every call and never caches it,
so it cannot be confused with the web driver from `driver()`.

### OAuth1 (Twitter)

```rust
let provider = manager.twitter_oauth1()?;
let temporary = provider.temporary_credentials().await?;
// Store the temporary credentials (token + secret) in the session,
// then redirect to:
let url = provider.authorization_url(&temporary);
// Callback: oauth_token + oauth_verifier ->
let token = provider.token_credentials(&temporary, &verifier).await?;
let user = provider.user(&token).await?; // or user_from_token_and_secret(...)
```

HMAC-SHA1 signing follows RFC 5849 (verified against the RFC's own
test vector in `tests/providers.rs`).

### Custom drivers

```rust
manager.extend("acme", Box::new(|config| {
    Ok(Arc::new(AcmeProvider::from_config(config.clone())) as Arc<dyn Provider>)
}));
```

Custom factories always win over built-in drivers with the same name.
`manager.forget_drivers()` / `forget_driver(name)` clear the cache.

### Framework bridge (`laravel::auth::social`)

If the app already uses the framework's social module, drivers can be
registered there instead of using `Manager` directly:

```rust
use laravel_socialite::register_drivers;

Application::configure().with_services(|app| {
    register_drivers(app.social());
});
```

The framework then handles redirect/state/PKCE/token exchange; this
crate supplies the authorize URL, token URL, scopes, and profile
mapping. **Excluded on purpose** (framework limitations, not crate
limitations):

- **Apple** — the framework reads the callback from the query string;
  Apple requires `form_post`. Use `AppleProvider` directly.
- **Twitter/X** — the framework sends the client secret as a form
  field when exchanging the code; Twitter requires HTTP Basic auth.
  Use the crate's provider directly.

## Testing

```rust
use laravel_socialite::{Manager, SocialiteFake, User};

let mut fake = SocialiteFake::new(Manager::empty());
fake.fake("google", Some(User::fake()));
let driver = fake.driver("google")?;
let user = driver.user_from_code("code", None, None, None).await?;
```

`SocialiteFake` wraps a `Manager` and returns `FakeProvider`s that
never touch the network. `User::fake()` mirrors upstream's fake user
defaults. In tests, HTTP is faked with the framework's
`laravel::http::client::fake()` (see `tests/providers.rs`).

## Differences from upstream

- **No session.** Upstream stores `state` and the PKCE verifier in
  the session and reads the callback from the request. This crate
  holds no session: `redirect_url()` returns a `Redirect { url,
  state, code_verifier }` for the app to store, and
  `user_from_code(code, state, expected_state, code_verifier)`
  verifies state with a constant-time comparison (`hash_equals`
  equivalent). This matches how the example app already handled
  Apple login.
- **Apple added** (see above); upstream core has none.
- **`driver("twitter")` returns the OAuth2 provider**, not OAuth1 as
  upstream defaults. OAuth1 Twitter is `Manager::driver_one("twitter")`
  / `twitter_oauth1()`. (`driver("twitter-oauth-2")` and `driver("x")`
  also exist.)
- **No `Socialite` facade / service provider.** `Manager` is
  constructed from a `Section<SocialiteConfig>`; the app wires it
  where it needs it.
- **LinkedIn legacy provider kept** (`r_liteprofile` /
  `r_emailaddress`) exactly as upstream, even though LinkedIn
  deprecated those endpoints — prefer `linkedin-openid`.
- **GitLab userinfo is `/api/v3/user`** as upstream (not `/api/v4`).
- **Twitter OAuth2 stateless quirk kept**: in stateless mode the
  `state` parameter sent is the literal string `"state"`, as upstream.
- **Facebook OIDC nonce** is supported via
  `FacebookProvider::user_from_code_with_nonce(...)` (upstream passes
  it through `with()`); the plain `user_from_code` path skips the
  nonce check when no nonce was stored.
- HTTP uses `laravel::http::client` only (no `reqwest` directly).

## What is NOT implemented

- **No social login "stateless" shortcut on `Manager`** — stateless
  mode is per-provider config (`ProviderConfig.stateless` /
  `provider.stateless()`), as upstream.
- **No `Socialite::driver()` global helper** — use `Manager`.
- **No user persistence / `find_or_create`** — that belongs to the
  app (see the example app's `social.rs` handler for the pattern).
- **No OAuth1 providers other than Twitter** — upstream only ships
  Twitter for OAuth1 too.

## License

MIT (same as upstream `laravel/socialite`).
