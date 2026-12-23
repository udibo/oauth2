//! [`ExternalAuthFlow`]: the two-step redirect sign-in (start, then finish
//! on the callback) with CSRF state, PKCE, nonce and attempt expiry.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::timing_safe_equal_string;
use udibo_oauth2::pkce::{generate_code_verifier, generate_state};
use udibo_oauth2::secret::SecretString;

use super::shared::{DUPLICATE_ISS_PROBLEM, is_callback_url, sanitize_provider_text};
use super::{
    ExternalAuthError, ExternalAuthErrorCode, ExternalAuthTransient, ExternalAuthorizationUrlInput,
    ExternalProfile, ExternalProfileInput, ExternalProvider,
};

/// How long a sign-in attempt may take by default: ten minutes.
pub const DEFAULT_MAX_TRANSIENT_AGE: Duration = Duration::from_secs(10 * 60);

/// The optional inputs of [`ExternalAuthFlow::start`].
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct ExternalAuthStart {
    /// The scopes to request instead of the provider's defaults.
    pub scopes: Option<Vec<String>>,
    /// The OIDC `prompt`, such as `select_account`.
    pub prompt: Option<String>,
}

impl ExternalAuthStart {
    /// Requests `scopes` instead of the provider's defaults.
    #[must_use]
    pub fn with_scopes(mut self, scopes: impl IntoIterator<Item = impl Into<String>>) -> Self {
        self.scopes = Some(scopes.into_iter().map(Into::into).collect());
        self
    }

    /// Sends `prompt`.
    #[must_use]
    pub fn with_prompt(mut self, prompt: impl Into<String>) -> Self {
        self.prompt = Some(prompt.into());
        self
    }
}

/// What [`ExternalAuthFlow::start`] answers: the URL to redirect to, and the
/// state to keep until the callback.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExternalAuthStartResult {
    /// The provider's authorization URL.
    pub url: String,
    /// The attempt's state, for [`ExternalAuthFlow::finish`].
    pub transient: ExternalAuthTransient,
}

/// A storage-free external sign-in for one provider. The library stores
/// nothing: the caller keeps the [`ExternalAuthTransient`] between the two
/// steps, and decides what to do with the profile.
pub struct ExternalAuthFlow {
    provider: Arc<dyn ExternalProvider>,
    max_transient_age: Duration,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for ExternalAuthFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExternalAuthFlow")
            .field("provider", &self.provider.id())
            .field("max_transient_age", &self.max_transient_age)
            .finish_non_exhaustive()
    }
}

fn millis(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH).map_or(0, |since| {
        u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
    })
}

impl ExternalAuthFlow {
    /// A flow for `provider`, with attempts valid for
    /// [`DEFAULT_MAX_TRANSIENT_AGE`].
    pub fn new(provider: Arc<dyn ExternalProvider>) -> Self {
        Self {
            provider,
            max_transient_age: DEFAULT_MAX_TRANSIENT_AGE,
            clock: Arc::new(SystemClock),
        }
    }

    /// How long an attempt may take between start and callback.
    #[must_use]
    pub fn with_max_transient_age(mut self, age: Duration) -> Self {
        self.max_transient_age = age;
        self
    }

    /// The time source for attempt expiry.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// The provider this flow drives.
    pub fn provider(&self) -> &Arc<dyn ExternalProvider> {
        &self.provider
    }

    /// Begins a sign-in: fresh state, plus a PKCE verifier and nonce when
    /// the provider uses them.
    ///
    /// # Errors
    ///
    /// The provider's error building the URL, such as `configuration` when
    /// OIDC discovery fails.
    pub async fn start(
        &self,
        redirect_uri: &str,
        options: ExternalAuthStart,
    ) -> Result<ExternalAuthStartResult, ExternalAuthError> {
        if !is_callback_url(redirect_uri) {
            return Err(ExternalAuthError::new(
                self.provider.id(),
                ExternalAuthErrorCode::Configuration,
                "the callback URI must be https, or plain http on localhost, a *.localhost host, \
                 127.0.0.1 or [::1], with no user information or fragment.",
            ));
        }
        let state = generate_state();
        let code_verifier = self.provider.uses_pkce().then(generate_code_verifier);
        let nonce = self.provider.uses_nonce().then(generate_state);
        let default_scopes;
        let scopes = match &options.scopes {
            Some(scopes) => scopes.as_slice(),
            None => {
                default_scopes = self.provider.default_scopes().to_vec();
                default_scopes.as_slice()
            }
        };
        let url = self
            .provider
            .build_authorization_url(ExternalAuthorizationUrlInput {
                redirect_uri,
                state: &state,
                code_verifier: code_verifier.as_deref(),
                nonce: nonce.as_deref(),
                scopes,
                prompt: options.prompt.as_deref(),
            })
            .await?;
        Ok(ExternalAuthStartResult {
            url,
            transient: ExternalAuthTransient {
                state,
                code_verifier: code_verifier.map(SecretString::from),
                nonce,
                provider: self.provider.id().to_owned(),
                redirect_uri: redirect_uri.to_owned(),
                created_at: millis(self.clock.now()),
            },
        })
    }

    /// Finishes a sign-in from the callback: `callback` is the callback URL,
    /// a path with its query (`/cb?code=...`), or the query alone. Checks
    /// the transient's provider and age (expired once it reaches the
    /// lifetime), that no `state`, `code`, `iss`, `error` or
    /// `error_description` repeats, the state (timing-safely), a provider
    /// error and the code, then has the provider redeem the code.
    ///
    /// # Errors
    ///
    /// `configuration` for a transient of another provider,
    /// `transient_expired`, `invalid_callback`, `state_mismatch`,
    /// `provider_error` for an error callback, or the provider's error.
    pub async fn finish(
        &self,
        callback: &str,
        transient: &ExternalAuthTransient,
    ) -> Result<ExternalProfile, ExternalAuthError> {
        let id = self.provider.id();
        let fail = |code, message: String| ExternalAuthError::new(id, code, message);
        if transient.provider != id {
            return Err(fail(
                ExternalAuthErrorCode::Configuration,
                format!(
                    "callback was given a transient started for provider \"{}\" — the app routed \
                     the callback to the wrong flow. Route each provider's callback to the flow \
                     built with that provider.",
                    transient.provider
                ),
            ));
        }
        let now_ms = millis(self.clock.now());
        if transient.created_at > now_ms {
            return Err(fail(
                ExternalAuthErrorCode::TransientExpired,
                "sign-in attempt was started in the future, so its transient was not written by \
                 this flow. Ask the user to start signing in again."
                    .to_owned(),
            ));
        }
        let age_ms = now_ms - transient.created_at;
        if u128::from(age_ms) >= self.max_transient_age.as_millis() {
            return Err(fail(
                ExternalAuthErrorCode::TransientExpired,
                format!(
                    "sign-in attempt expired ({}ms or older). Ask the user to start signing in \
                     again.",
                    self.max_transient_age.as_millis()
                ),
            ));
        }
        let params = query_pairs(callback);
        let repeated = REPEATABLE_NEVER
            .iter()
            .find(|name| params.iter().filter(|(key, _)| key == *name).count() > 1);
        match repeated {
            Some(&"iss") => {
                return Err(fail(
                    ExternalAuthErrorCode::InvalidCallback,
                    format!("{DUPLICATE_ISS_PROBLEM}. Ask the user to start again."),
                ));
            }
            Some(name) => {
                return Err(fail(
                    ExternalAuthErrorCode::InvalidCallback,
                    format!(
                        "callback repeats the \"{name}\" parameter, so it is not one provider's \
                         answer. Ask the user to start again."
                    ),
                ));
            }
            None => {}
        }
        let first = |name: &str| {
            params
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str())
        };
        let state = first("state").filter(|state| !state.is_empty());
        let Some(state) = state else {
            return Err(fail(
                ExternalAuthErrorCode::InvalidCallback,
                "callback is missing the \"state\" parameter — the URL is not a provider \
                 callback, or the provider dropped the state."
                    .to_owned(),
            ));
        };
        if !timing_safe_equal_string(state, &transient.state) {
            return Err(fail(
                ExternalAuthErrorCode::StateMismatch,
                "callback \"state\" does not match this sign-in attempt — possible CSRF, or a \
                 stale/mixed-up attempt. Ask the user to start again."
                    .to_owned(),
            ));
        }
        if let Some(error) = first("error").filter(|error| !error.is_empty()) {
            let error = sanitize_provider_text(error);
            let description =
                sanitize_provider_text(first("error_description").unwrap_or_default());
            let description = if description.is_empty() {
                String::new()
            } else {
                format!(" ({description})")
            };
            return Err(fail(
                ExternalAuthErrorCode::ProviderError,
                format!(
                    "provider returned an error on the callback: \"{error}\"{description}. \
                     \"access_denied\" means the user cancelled; \"redirect_uri_mismatch\" means \
                     the redirectUri is not registered with the provider exactly as sent."
                ),
            ));
        }
        let Some(code) = first("code").filter(|code| !code.is_empty()) else {
            return Err(fail(
                ExternalAuthErrorCode::InvalidCallback,
                "callback is missing the \"code\" parameter.".to_owned(),
            ));
        };
        self.provider
            .fetch_profile(ExternalProfileInput {
                code,
                redirect_uri: &transient.redirect_uri,
                code_verifier: transient
                    .code_verifier
                    .as_ref()
                    .map(SecretString::expose_secret),
                nonce: transient.nonce.as_deref(),
                iss: first("iss"),
            })
            .await
    }
}

/// A callback carries each of these once; a repeat is a forged or mixed-up URL.
const REPEATABLE_NEVER: [&str; 5] = ["state", "code", "iss", "error", "error_description"];

fn query_pairs(callback: &str) -> Vec<(String, String)> {
    let query = match url::Url::parse(callback) {
        Ok(url) => url.query().unwrap_or_default().to_owned(),
        Err(_) => {
            let query = callback
                .split_once('?')
                .map_or(callback, |(_, query)| query);
            query
                .split_once('#')
                .map_or(query, |(query, _)| query)
                .to_owned()
        }
    };
    url::form_urlencoded::parse(query.as_bytes())
        .into_owned()
        .collect()
}

#[cfg(test)]
mod tests;
