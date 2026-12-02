//! LinkedIn, mirror dari `Two\LinkedInProvider` (legacy) dan
//! `Two\LinkedInOpenIdProvider` (OpenID Connect).
//!
//! Provider legacy memakai API v2 (`/me` + `/emailAddress`) dengan nama
//! yang dilokalisasi dan avatar per lebar gambar, persis seperti upstream.
//! LinkedIn sendiri sudah menghentikan scope `r_liteprofile` /
//! `r_emailaddress` untuk aplikasi baru — untuk login baru pakai
//! [`LinkedInOpenIdProvider`] (scope `openid profile email`).

use std::future::Future;
use std::pin::Pin;

use laravel::http::client;
use serde_json::Value;

use crate::error::Error;
use crate::two::{Provider, ProviderConfig};
use crate::user::{User, boolean, nested_string, string, string_or_number};

/// Driver login LinkedIn (legacy, API v2).
#[derive(Debug, Clone)]
pub struct LinkedInProvider {
    config: ProviderConfig,
}

impl LinkedInProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            config: ProviderConfig::new(client_id, client_secret, redirect_url),
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`).
    pub fn from_config(config: ProviderConfig) -> Self {
        Self { config }
    }
}

impl Provider for LinkedInProvider {
    fn name(&self) -> &str {
        "linkedin"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://www.linkedin.com/oauth/v2/authorization".to_owned()
    }

    fn token_url(&self) -> String {
        "https://www.linkedin.com/oauth/v2/accessToken".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["r_liteprofile", "r_emailaddress"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        let with_vanity = self
            .effective_scopes()
            .iter()
            .any(|scope| scope == "r_liteprofile");
        Box::pin(async move {
            let mut fields = vec![
                "id",
                "firstName",
                "lastName",
                "profilePicture(displayImage~:playableStreams)",
            ];
            if with_vanity {
                fields.push("vanityName");
            }
            let mut profile: Value = client::get("https://api.linkedin.com/v2/me")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-RestLi-Protocol-Version", "2.0.0")
                .query([("projection", format!("({})", fields.join(",")))])
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            let email: Value = client::get("https://api.linkedin.com/v2/emailAddress")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-RestLi-Protocol-Version", "2.0.0")
                .query([("q", "members"), ("projection", "(elements*(handle~))")])
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            if let Some(handle) = email
                .get("elements")
                .and_then(Value::as_array)
                .and_then(|elements| elements.first())
                .and_then(|element| element.get("handle~"))
            {
                profile["emailAddress"] = handle.clone();
            }
            Ok(profile)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let locale = format!(
            "{}_{}",
            nested_string(&raw, "firstName.preferredLocale.language").unwrap_or_default(),
            nested_string(&raw, "firstName.preferredLocale.country").unwrap_or_default()
        );
        let first_name = localized_name(&raw, "firstName", &locale);
        let last_name = localized_name(&raw, "lastName", &locale);
        let mut user = User::new(string_or_number(&raw, "id").unwrap_or_default());
        user.name = match (&first_name, &last_name) {
            (Some(first), Some(last)) => Some(format!("{first} {last}")),
            (Some(first), None) => Some(first.clone()),
            (None, Some(last)) => Some(last.clone()),
            (None, None) => None,
        };
        if let Some(first) = first_name {
            user.attributes
                .insert("first_name".to_owned(), Value::String(first));
        }
        if let Some(last) = last_name {
            user.attributes
                .insert("last_name".to_owned(), Value::String(last));
        }
        user.email = nested_string(&raw, "emailAddress.emailAddress");
        user.avatar = avatar_at_width(&raw, 100);
        user.attributes.insert(
            "avatar_original".to_owned(),
            avatar_at_width(&raw, 800)
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
        user.raw = raw;
        user
    }
}

/// Driver login LinkedIn via OpenID Connect (`/v2/userinfo`).
#[derive(Debug, Clone)]
pub struct LinkedInOpenIdProvider {
    config: ProviderConfig,
}

impl LinkedInOpenIdProvider {
    /// Driver baru dari tiga kunci wajib.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        redirect_url: impl Into<String>,
    ) -> Self {
        Self {
            config: ProviderConfig::new(client_id, client_secret, redirect_url),
        }
    }

    /// Driver baru dari config yang sudah jadi (dipakai `Manager`).
    pub fn from_config(config: ProviderConfig) -> Self {
        Self { config }
    }
}

impl Provider for LinkedInOpenIdProvider {
    fn name(&self) -> &str {
        "linkedin-openid"
    }

    fn config(&self) -> &ProviderConfig {
        &self.config
    }

    fn config_mut(&mut self) -> &mut ProviderConfig {
        &mut self.config
    }

    fn auth_url(&self) -> String {
        "https://www.linkedin.com/oauth/v2/authorization".to_owned()
    }

    fn token_url(&self) -> String {
        "https://www.linkedin.com/oauth/v2/accessToken".to_owned()
    }

    fn default_scopes(&self) -> &[&str] {
        &["openid", "profile", "email"]
    }

    fn scope_separator(&self) -> &str {
        " "
    }

    fn get_user_by_token(
        &self,
        token: &str,
    ) -> Pin<Box<dyn Future<Output = Result<Value, Error>> + Send + '_>> {
        let token = token.to_owned();
        Box::pin(async move {
            let user: Value = client::get("https://api.linkedin.com/v2/userinfo")
                .header("Authorization", format!("Bearer {token}"))
                .header("X-RestLi-Protocol-Version", "2.0.0")
                .query([(
                    "projection",
                    "(sub,email,email_verified,name,given_name,family_name,picture)",
                )])
                .accept_json()
                .ensure_successful()
                .await?
                .json()?;
            Ok(user)
        })
    }

    fn map_user(&self, raw: Value) -> User {
        let mut user = User::new(string(&raw, "sub").unwrap_or_default());
        user.name = string(&raw, "name");
        user.email = string(&raw, "email");
        user.email_verified = boolean(&raw, "email_verified");
        user.avatar = string(&raw, "picture");
        if let Some(avatar) = user.avatar.clone() {
            user.attributes
                .insert("avatar_original".to_owned(), Value::String(avatar));
        }
        if let Some(first) = string(&raw, "given_name") {
            user.attributes
                .insert("first_name".to_owned(), Value::String(first));
        }
        if let Some(last) = string(&raw, "family_name") {
            user.attributes
                .insert("last_name".to_owned(), Value::String(last));
        }
        user.raw = raw;
        user
    }
}

/// Nama yang dilokalisasi: `firstName.localized.en_US`.
fn localized_name(raw: &Value, field: &str, locale: &str) -> Option<String> {
    raw.get(field)?
        .get("localized")?
        .get(locale)?
        .as_str()
        .map(str::to_owned)
}

/// URL avatar dengan lebar gambar tertentu (100 atau 800), seperti
/// pemilihan `$avatar` / `$originalAvatar` di upstream.
fn avatar_at_width(raw: &Value, width: u64) -> Option<String> {
    let elements = raw
        .get("profilePicture")?
        .get("displayImage~")?
        .get("elements")?
        .as_array()?;
    for element in elements {
        let still = element
            .get("data")?
            .get("com.linkedin.digitalmedia.mediaartifact.StillImage")?;
        let element_width = still
            .get("storageSize")
            .and_then(|size| size.get("width"))
            .and_then(Value::as_u64)
            .or_else(|| {
                still
                    .get("displaySize")
                    .and_then(|size| size.get("width"))
                    .and_then(Value::as_u64)
            });
        if element_width == Some(width) {
            return still
                .get("identifiers")?
                .as_array()?
                .first()?
                .get("identifier")?
                .as_str()
                .map(str::to_owned);
        }
    }
    None
}
