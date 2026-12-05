//! The authorize endpoint's hooks: who is signed in, and what they
//! consented to.
//!
//! [`SignIn`] reports the IDP session's user and when it signed in as
//! `auth_time`. It reports `reauthenticated` only when that session signed
//! in for this exact authorize URL within the last ten minutes, and
//! otherwise, when the request asks for a fresh sign-in (`prompt=login`) or
//! a recent one (`max_age`), sends the user to `/login`, which records the
//! URL it returns to on the new session.

use std::sync::Arc;
use std::time::SystemTime;

use bytes::Bytes;
use http::header::LOCATION;
use http::{HeaderValue, StatusCode};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthenticationOutcome,
    AuthorizeAuthentication, Consent, HandleConsent, satisfies_authentication_request,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::AuthenticationContext;
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::async_trait;
use udibo_oauth2::{Request, Response};

use super::consent::{Decision, consent_page};
use crate::App;
use crate::html::encode_component;
use crate::server::{Demo, DemoContext, DemoUser};
use crate::sessions::{cookie, now_seconds};

const REAUTHENTICATION_WINDOW_SECONDS: u64 = 10 * 60;

fn redirect(location: &str) -> Response {
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(location) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, location);
    }
    response
}

fn path_and_query(request: &Request) -> String {
    request
        .uri()
        .path_and_query()
        .map_or_else(|| request.uri().path().to_owned(), ToString::to_string)
}

/// Answers the authorize endpoint's "who is signed in".
pub(crate) struct SignIn(pub(crate) Arc<App>);

#[async_trait]
impl AuthenticateUser<Demo, Arc<DemoContext>> for SignIn {
    async fn authenticate(
        &self,
        request: &Request,
        _context: &Arc<DemoContext>,
        authentication: &AuthorizeAuthentication<'_, Demo>,
    ) -> Result<Authentication<Demo>, ServiceError> {
        let return_to = path_and_query(request);
        let login = || {
            Authentication::Respond(redirect(&format!(
                "/login?return_to={}",
                encode_component(&return_to)
            )))
        };
        let Some(session) = self.0.idp.read(request.headers()) else {
            return Ok(login());
        };
        let Some(user) = self.0.users.user(&session.user_id).await? else {
            return Ok(login());
        };
        let reauthenticated = session.signed_in_for.as_deref() == Some(return_to.as_str())
            && now_seconds().saturating_sub(session.auth_time) <= REAUTHENTICATION_WINDOW_SECONDS;
        let context = AuthenticationContext {
            auth_time: Some(session.auth_time),
            ..AuthenticationContext::default()
        };
        let outcome = AuthenticationOutcome::new(Some(context.clone()), reauthenticated);
        if !satisfies_authentication_request(&authentication.request, &outcome, SystemTime::now()) {
            return Ok(login());
        }
        let mut authenticated = Authenticated::new(user);
        authenticated.authentication_context = Some(context);
        authenticated.reauthenticated = reauthenticated;
        Ok(Authentication::Authenticated(authenticated))
    }
}

/// Answers the authorize endpoint's "did they consent": the decision the
/// consent form recorded for this user, client and scope, else the consent
/// page. The granted scope is narrowed to what the user may grant.
pub(crate) struct Approval(pub(crate) Arc<App>);

#[async_trait]
impl HandleConsent<Demo, Arc<DemoContext>> for Approval {
    async fn consent(
        &self,
        request: &Request,
        _context: &Arc<DemoContext>,
        scope: Option<&BasicScope>,
        user: &DemoUser,
        authentication: &AuthorizeAuthentication<'_, Demo>,
    ) -> Result<Consent<Demo>, ServiceError> {
        let raw_scope = crate::routes::query(request.uri(), "scope").unwrap_or_default();
        let consent_id = cookie(request.headers(), super::consent::CONSENT_COOKIE_NAME);
        let decision = consent_id.and_then(|id| {
            self.0
                .consents
                .take(&id, &user.id, &authentication.client.id, &raw_scope)
        });
        let max_scope: BasicScope = user.max_scope.parse()?;
        let granted = scope.map(|scope| BasicScope::intersection(scope, &max_scope));
        Ok(match decision {
            None => {
                let shown = granted
                    .as_ref()
                    .map(ToString::to_string)
                    .filter(|scope| !scope.is_empty());
                let query = request
                    .uri()
                    .query()
                    .map(|query| format!("?{query}"))
                    .unwrap_or_default();
                let html = consent_page(authentication.client, shown.as_deref(), user, &query);
                let mut response = Response::new(Bytes::from(html));
                response.headers_mut().insert(
                    http::header::CONTENT_TYPE,
                    HeaderValue::from_static("text/html; charset=UTF-8"),
                );
                Consent::Respond(response)
            }
            Some(Decision::Deny) => Consent::Denied,
            Some(Decision::Approve) => Consent::Approved { scope: granted },
        })
    }
}
