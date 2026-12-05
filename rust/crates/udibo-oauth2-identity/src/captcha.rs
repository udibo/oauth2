//! Bring-your-own bot-challenge verification for identity endpoints.
//! [`CaptchaProvider`] verifies a client-issued challenge token server-side;
//! Cloudflare Turnstile, hCaptcha and reCAPTCHA all fit it, so nothing here
//! depends on a vendor SDK. [`verify_captcha`] adds the discipline a sign-in
//! flow needs: a missing or rejected token is a refusal, while a provider
//! outage falls back to the rate-limit and lockout floor by default rather
//! than locking everyone out. No provider means no challenge.

use async_trait::async_trait;

use crate::error::IdentityError;

/// What a [`CaptchaProvider`] is told about the request it scores.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct CaptchaVerifyContext {
    /// The caller's IP, for providers that fold network reputation into the
    /// score (`remoteip`).
    pub ip: Option<String>,
    /// The flow the token was issued for (`"signup"`, `"signin"`), for
    /// providers that bind a token to an action.
    pub action: Option<String>,
}

impl CaptchaVerifyContext {
    /// An empty context.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the caller's IP.
    #[must_use]
    pub fn with_ip(mut self, ip: impl Into<String>) -> Self {
        self.ip = Some(ip.into());
        self
    }

    /// Sets the flow the token was issued for.
    #[must_use]
    pub fn with_action(mut self, action: impl Into<String>) -> Self {
        self.action = Some(action.into());
        self
    }
}

/// What [`CaptchaProvider::verify`] answers.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct CaptchaVerifyResult {
    /// Whether the token is a valid, unspent solution to a real challenge.
    /// `false` is a genuine rejection (forged, replayed or expired).
    pub success: bool,
    /// The provider's confidence in `[0, 1]`, higher meaning more likely
    /// human, for providers that score. [`verify_captcha`] decides on
    /// `success` alone.
    pub score: Option<f64>,
}

impl CaptchaVerifyResult {
    /// A result of `success` with no score.
    pub fn new(success: bool) -> Self {
        Self {
            success,
            score: None,
        }
    }

    /// Sets the provider's score.
    #[must_use]
    pub fn with_score(mut self, score: f64) -> Self {
        self.score = Some(score);
        self
    }
}

/// The seam a bot-challenge vendor plugs into. The crate ships no provider:
/// implement this against your provider's siteverify endpoint (one HTTPS
/// POST) or a bot-detection service you already run.
#[async_trait]
pub trait CaptchaProvider: Send + Sync {
    /// Verifies `token` server-side. Answer `Ok` with `success: false` for a
    /// genuine rejection, including any `4xx` answer (a malformed token, a
    /// bad secret, a throttle), so those refuse rather than pass.
    ///
    /// # Errors
    ///
    /// Only when the provider cannot answer (network error, timeout, `5xx`).
    /// [`verify_captcha`] lets the request through on an error by default,
    /// so an error for a `4xx` turns a rejected token into a pass.
    async fn verify(
        &self,
        token: &str,
        context: &CaptchaVerifyContext,
    ) -> Result<CaptchaVerifyResult, IdentityError>;
}

/// What [`verify_captcha`] does when the provider cannot answer.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CaptchaOutagePolicy {
    /// Let the request through (the default), so an outage falls back to the
    /// rate-limit and lockout floor instead of blocking every user.
    #[default]
    FailOpen,
    /// Refuse the request.
    FailClosed,
}

/// Whether the flow may proceed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CaptchaDecision {
    /// Proceed.
    Pass,
    /// Refuse.
    Fail,
}

/// What [`verify_captcha`] answers.
#[derive(Clone, Copy, Debug, PartialEq)]
#[non_exhaustive]
pub struct CaptchaOutcome {
    /// Whether the flow may proceed.
    pub decision: CaptchaDecision,
    /// Whether a provider evaluated a token; `false` means none was
    /// configured, distinct from a pass a provider granted.
    pub challenged: bool,
    /// The provider's score, when it returned one.
    pub score: Option<f64>,
    /// Whether the provider could not be reached, so the outcome came from
    /// the [`CaptchaOutagePolicy`] rather than an evaluation. Audit it: a
    /// degraded pass is a window where only the rate-limit and lockout floor
    /// protects the endpoint.
    pub degraded: bool,
}

/// Verifies a client-issued token: no provider passes unchallenged; a
/// missing or empty token fails; otherwise the provider's `success` decides,
/// and a provider error is decided by `outage`, marked `degraded`. Never
/// fails, so a broken provider becomes a decision. Compose it with the rate
/// limiter and lockout; it does not replace them.
///
/// ```
/// use udibo_oauth2_identity::captcha::{
///     CaptchaDecision, CaptchaOutagePolicy, CaptchaVerifyContext, verify_captcha,
/// };
///
/// # futures_executor::block_on(async {
/// let outcome = verify_captcha(
///     None,
///     Some("token"),
///     &CaptchaVerifyContext::new().with_action("signin"),
///     CaptchaOutagePolicy::FailOpen,
/// )
/// .await;
/// assert_eq!(outcome.decision, CaptchaDecision::Pass);
/// assert!(!outcome.challenged);
/// # });
/// ```
pub async fn verify_captcha(
    provider: Option<&dyn CaptchaProvider>,
    token: Option<&str>,
    context: &CaptchaVerifyContext,
    outage: CaptchaOutagePolicy,
) -> CaptchaOutcome {
    let outcome = |decision, challenged, score, degraded| CaptchaOutcome {
        decision,
        challenged,
        score,
        degraded,
    };
    let Some(provider) = provider else {
        return outcome(CaptchaDecision::Pass, false, None, false);
    };
    let Some(token) = token.filter(|token| !token.is_empty()) else {
        return outcome(CaptchaDecision::Fail, true, None, false);
    };
    match provider.verify(token, context).await {
        Ok(result) => outcome(
            if result.success {
                CaptchaDecision::Pass
            } else {
                CaptchaDecision::Fail
            },
            true,
            result.score,
            false,
        ),
        Err(error) => {
            let fail_open = outage == CaptchaOutagePolicy::FailOpen;
            tracing::error!(
                %error,
                "captcha provider verify failed ({})",
                if fail_open {
                    "fail-open, allowing"
                } else {
                    "fail-closed, refusing"
                }
            );
            outcome(
                if fail_open {
                    CaptchaDecision::Pass
                } else {
                    CaptchaDecision::Fail
                },
                true,
                None,
                true,
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use futures_executor::block_on;

    use super::*;
    use crate::error::IdentityErrorCode;

    #[derive(Default)]
    struct Recording {
        calls: Mutex<Vec<(String, CaptchaVerifyContext)>>,
        answer: Option<CaptchaVerifyResult>,
    }

    #[async_trait]
    impl CaptchaProvider for Recording {
        async fn verify(
            &self,
            token: &str,
            context: &CaptchaVerifyContext,
        ) -> Result<CaptchaVerifyResult, IdentityError> {
            self.calls
                .lock()
                .unwrap()
                .push((token.to_owned(), context.clone()));
            self.answer.ok_or_else(|| {
                IdentityError::new(IdentityErrorCode::Unexpected).with_message("siteverify 503")
            })
        }
    }

    fn verify(
        provider: &Recording,
        token: Option<&str>,
        outage: CaptchaOutagePolicy,
    ) -> CaptchaOutcome {
        block_on(verify_captcha(
            Some(provider),
            token,
            &CaptchaVerifyContext::new(),
            outage,
        ))
    }

    #[test]
    fn passes_unchallenged_when_no_provider_is_configured() {
        let outcome = block_on(verify_captcha(
            None,
            None,
            &CaptchaVerifyContext::new(),
            CaptchaOutagePolicy::FailClosed,
        ));
        assert_eq!(
            outcome,
            CaptchaOutcome {
                decision: CaptchaDecision::Pass,
                challenged: false,
                score: None,
                degraded: false,
            }
        );
    }

    #[test]
    fn hands_token_and_context_to_provider_on_a_pass() {
        let provider = Recording {
            answer: Some(CaptchaVerifyResult::new(true).with_score(0.9)),
            ..Recording::default()
        };
        let context = CaptchaVerifyContext::new()
            .with_ip("203.0.113.7")
            .with_action("signin");
        let outcome = block_on(verify_captcha(
            Some(&provider),
            Some("tok"),
            &context,
            CaptchaOutagePolicy::FailOpen,
        ));
        assert_eq!(
            outcome,
            CaptchaOutcome {
                decision: CaptchaDecision::Pass,
                challenged: true,
                score: Some(0.9),
                degraded: false,
            }
        );
        assert_eq!(
            *provider.calls.lock().unwrap(),
            [("tok".to_owned(), context)]
        );
    }

    #[test]
    fn fails_a_token_the_provider_rejects() {
        let provider = Recording {
            answer: Some(CaptchaVerifyResult::new(false)),
            ..Recording::default()
        };
        let outcome = verify(&provider, Some("tok"), CaptchaOutagePolicy::FailOpen);
        assert_eq!(outcome.decision, CaptchaDecision::Fail);
        assert!(outcome.challenged && !outcome.degraded);
    }

    #[test]
    fn fails_a_missing_or_empty_token_without_calling_the_provider() {
        let provider = Recording::default();
        for token in [None, Some("")] {
            let outcome = verify(&provider, token, CaptchaOutagePolicy::FailOpen);
            assert_eq!(outcome.decision, CaptchaDecision::Fail);
            assert!(outcome.challenged && !outcome.degraded);
        }
        assert!(provider.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn fails_open_on_a_provider_outage_by_default() {
        let outcome = verify(
            &Recording::default(),
            Some("tok"),
            CaptchaOutagePolicy::default(),
        );
        assert_eq!(outcome.decision, CaptchaDecision::Pass);
        assert!(outcome.challenged && outcome.degraded);
    }

    #[test]
    fn fails_closed_on_a_provider_outage_when_configured() {
        let outcome = verify(
            &Recording::default(),
            Some("tok"),
            CaptchaOutagePolicy::FailClosed,
        );
        assert_eq!(outcome.decision, CaptchaDecision::Fail);
        assert!(outcome.challenged && outcome.degraded);
    }
}
