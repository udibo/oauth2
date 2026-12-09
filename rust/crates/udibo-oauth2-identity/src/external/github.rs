//! [`GithubProvider`]: GitHub OAuth Apps, with PKCE, the user from
//! `/user` and the email chosen from `/user/emails`.

use std::fmt;
use std::sync::Arc;

use serde_json::{Map, Value};
use udibo_oauth2::pkce::generate_code_challenge;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::transport::HttpClient;

use super::shared::{
    assert_authorization_response_issuer, describe, get, read_failed, with_query_params,
};
use super::token_exchange::{TokenExchange, run_token_exchange};
use super::{
    ExternalAuthError, ExternalAuthErrorCode, ExternalAuthorizationUrlInput, ExternalProfile,
    ExternalProfileInput, ExternalProvider,
};

const GITHUB_ISSUER: &str = "https://github.com";
const GITHUB_AUTHORIZE_URL: &str = "https://github.com/login/oauth/authorize";
const GITHUB_TOKEN_URL: &str = "https://github.com/login/oauth/access_token";
const GITHUB_USER_URL: &str = "https://api.github.com/user";
const GITHUB_EMAILS_URL: &str = "https://api.github.com/user/emails";

/// The GitHub connector (id `github`, scopes `read:user user:email`). The
/// email is the primary address, else a verified one, else the first, else
/// the public profile email; `email_verified` is that entry's `verified`.
pub struct GithubProvider {
    client_id: String,
    client_secret: SecretString,
    default_scopes: Vec<String>,
    http: Arc<dyn HttpClient>,
}

impl fmt::Debug for GithubProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GithubProvider")
            .field("client_id", &self.client_id)
            .finish_non_exhaustive()
    }
}

struct EmailEntry {
    email: String,
    primary: bool,
    verified: bool,
}

fn parse_emails(raw: Option<&Value>) -> Option<Vec<EmailEntry>> {
    let Value::Array(entries) = raw? else {
        return None;
    };
    Some(
        entries
            .iter()
            .filter_map(Value::as_object)
            .filter_map(|entry| {
                let email = entry
                    .get("email")
                    .and_then(Value::as_str)
                    .filter(|email| !email.is_empty())?;
                Some(EmailEntry {
                    email: email.to_owned(),
                    primary: entry.get("primary") == Some(&Value::Bool(true)),
                    verified: entry.get("verified") == Some(&Value::Bool(true)),
                })
            })
            .collect(),
    )
}

fn token_error_hint(error: Option<&str>) -> String {
    match error {
        Some("incorrect_client_credentials") => {
            "Check clientId/clientSecret against the GitHub OAuth App settings."
        }
        Some("redirect_uri_mismatch") => {
            "The redirectUri must exactly match the \"Authorization callback URL\" configured on \
             the GitHub OAuth App."
        }
        Some("bad_verification_code") => {
            "The code expired or was already used — ask the user to start signing in again."
        }
        _ => "See https://docs.github.com/apps/oauth-apps for the error's meaning.",
    }
    .to_owned()
}

impl GithubProvider {
    /// A connector for the GitHub OAuth App with these credentials.
    pub fn new(
        client_id: impl Into<String>,
        client_secret: impl Into<SecretString>,
        http: Arc<dyn HttpClient>,
    ) -> Self {
        Self {
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            default_scopes: vec!["read:user".to_owned(), "user:email".to_owned()],
            http,
        }
    }

    /// The scopes requested when the caller names none.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.default_scopes = scopes.into_iter().map(Into::into).collect();
        self
    }

    async fn get_json(
        &self,
        url: &str,
        access_token: &str,
    ) -> Result<Option<Value>, ExternalAuthError> {
        let authorization = format!("Bearer {access_token}");
        let response = get(
            self.http.as_ref(),
            url,
            &[
                ("authorization", &authorization),
                ("accept", "application/vnd.github+json"),
            ],
        )
        .await
        .map_err(|error| read_failed("github", url, error))?;
        if !response.status().is_success() {
            return Ok(None);
        }
        serde_json::from_slice(response.body())
            .map(Some)
            .map_err(|error| {
                ExternalAuthError::new(
                    "github",
                    ExternalAuthErrorCode::ProviderError,
                    format!(
                        "{url} returned a response that was not valid JSON ({}).",
                        describe(&error)
                    ),
                )
                .with_source(error)
            })
    }
}

#[async_trait::async_trait]
impl ExternalProvider for GithubProvider {
    fn id(&self) -> &str {
        "github"
    }

    fn display_name(&self) -> &str {
        "GitHub"
    }

    fn default_scopes(&self) -> &[String] {
        &self.default_scopes
    }

    fn uses_pkce(&self) -> bool {
        true
    }

    fn uses_nonce(&self) -> bool {
        false
    }

    async fn build_authorization_url(
        &self,
        input: ExternalAuthorizationUrlInput<'_>,
    ) -> Result<String, ExternalAuthError> {
        let scope = input.scopes.join(" ");
        let challenge = input
            .code_verifier
            .filter(|verifier| !verifier.is_empty())
            .map(generate_code_challenge);
        let mut params = vec![
            ("client_id", self.client_id.as_str()),
            ("redirect_uri", input.redirect_uri),
            ("scope", scope.as_str()),
            ("state", input.state),
        ];
        if let Some(challenge) = &challenge {
            params.extend([
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ]);
        }
        if let Some(prompt) = input.prompt.filter(|prompt| !prompt.is_empty()) {
            params.push(("prompt", prompt));
        }
        with_query_params(GITHUB_AUTHORIZE_URL, &params).map_err(|error| {
            ExternalAuthError::new(
                "github",
                ExternalAuthErrorCode::Configuration,
                error.to_string(),
            )
        })
    }

    async fn fetch_profile(
        &self,
        input: ExternalProfileInput<'_>,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        assert_authorization_response_issuer("github", input.iss, GITHUB_ISSUER, false)?;
        let mut form = vec![
            ("client_id", self.client_id.as_str()),
            ("client_secret", self.client_secret.expose_secret()),
            ("code", input.code),
            ("redirect_uri", input.redirect_uri),
        ];
        if let Some(verifier) = input.code_verifier.filter(|verifier| !verifier.is_empty()) {
            form.push(("code_verifier", verifier));
        }
        let token = run_token_exchange(
            self.http.as_ref(),
            TokenExchange {
                provider: "github",
                display_name: "GitHub",
                endpoint: GITHUB_TOKEN_URL,
                form,
                required_field: "access_token",
                http_error_hint: "Check that clientId/clientSecret match the GitHub OAuth App and \
                                  try again.",
                token_error_hint,
            },
        )
        .await?;
        let access_token = SecretString::from(token.value);
        let user = self
            .get_json(GITHUB_USER_URL, access_token.expose_secret())
            .await?;
        let user: Option<Map<String, Value>> = match user {
            Some(Value::Object(user)) => Some(user),
            _ => None,
        };
        let Some(mut user) =
            user.filter(|user| !matches!(user.get("id"), None | Some(Value::Null)))
        else {
            return Err(ExternalAuthError::new(
                "github",
                ExternalAuthErrorCode::ProviderError,
                format!(
                    "could not load the user profile from {GITHUB_USER_URL}. The access token was \
                     issued but lacks profile access — ensure the \"read:user\" scope is \
                     requested."
                ),
            ));
        };
        let Some(subject) = user.get("id").and_then(github_user_id) else {
            return Err(ExternalAuthError::new(
                "github",
                ExternalAuthErrorCode::ProviderError,
                "the GitHub profile's id is not a positive integer.",
            ));
        };
        let emails = self
            .get_json(GITHUB_EMAILS_URL, access_token.expose_secret())
            .await?;
        let entries = parse_emails(emails.as_ref());
        let chosen = entries.as_ref().and_then(|entries| {
            entries
                .iter()
                .find(|entry| entry.primary)
                .or_else(|| entries.iter().find(|entry| entry.verified))
                .or_else(|| entries.first())
        });
        let public_email = user.get("email").and_then(Value::as_str).map(str::to_owned);
        let profile = ExternalProfile {
            provider: "github".to_owned(),
            subject,
            email: chosen.map(|entry| entry.email.clone()).or(public_email),
            email_verified: chosen.is_some_and(|entry| entry.verified),
            name: user.get("name").and_then(Value::as_str).map(str::to_owned),
            picture: user
                .get("avatar_url")
                .and_then(Value::as_str)
                .map(str::to_owned),
            given_name: None,
            family_name: None,
            raw: Map::new(),
        };
        if let Some(emails @ Value::Array(_)) = emails {
            user.insert("emails".to_owned(), emails);
        }
        Ok(ExternalProfile {
            raw: user,
            ..profile
        })
    }
}

fn github_user_id(value: &Value) -> Option<String> {
    let text = match value {
        Value::Number(number) => number.as_u64()?.to_string(),
        Value::String(text) => text.clone(),
        _ => return None,
    };
    let canonical = text.parse::<u64>().ok().filter(|id| *id > 0)?.to_string();
    (canonical == text).then_some(text)
}

#[cfg(test)]
mod tests;
