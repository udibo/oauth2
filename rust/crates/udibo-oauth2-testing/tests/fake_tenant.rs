//! FakeTenant behaviour beyond the tenant contract: what a test seeds, and
//! how the fake models browsers, login sessions and its own clock.
#![cfg(feature = "tenant")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, LOCATION, SET_COOKIE};
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Map, Value, json};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::crypto::{base64url_decode, fill_random};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::GrantType;
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier};
use udibo_oauth2::resource::{JwksTokenReader, JwtAccessTokenClaims, JwtAccessTokenMapper};
use udibo_oauth2::services::{TokenReader, async_trait};
use udibo_oauth2_testing::clock::ManualClock;
use udibo_oauth2_testing::contract::block_on;
use udibo_oauth2_testing::tenant::{
    FakeTenant, FakeTenantClient, FakeTenantClientType, FakeTenantGrant, FakeTenantLinkedAccount,
    FakeTenantMachinePermission, FakeTenantMembership, FakeTenantOptions, FakeTenantOrganization,
    FakeTenantOrganizationRole, FakeTenantSignIn, FakeTenantSubject, FakeTenantTokenRequest,
    FakeTenantTypes, FakeTenantUser,
};

const APP: (&str, &str) = ("app", "app-secret");
const PARTNER: (&str, &str) = ("partner", "partner-secret");
const REPORTER: (&str, &str) = ("reporter", "reporter-secret");
const JWT_REPORTER: (&str, &str) = ("jwt-reporter", "jwt-reporter-secret");
const ORGANIZATIONS_READ: &str = "identity:organizations:read";
const ORGANIZATIONS_WRITE: &str = "identity:organizations:write";
const MCP: &str = "http://127.0.0.1:1/mcp";
const REDIRECT: &str = "http://app.localhost/auth/callback";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);

struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

/// A browser's cookie jar, as far as the tenant's login session goes.
#[derive(Default)]
struct Browser {
    cookie: Option<String>,
}

struct Harness {
    tenant: FakeTenant,
}

fn new_id() -> String {
    let mut bytes = [0_u8; 12];
    fill_random(&mut bytes);
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

fn query_value(location: &str, name: &str) -> Option<String> {
    let url = url::Url::parse(location).ok()?;
    url.query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&base64url_decode(part).unwrap()).unwrap()
}

impl Harness {
    fn on(issuer: &str) -> Self {
        Self::with(FakeTenantOptions::new(issuer))
    }

    fn with(options: FakeTenantOptions) -> Self {
        let tenant = FakeTenant::new(options).unwrap();
        tenant
            .add_client(
                FakeTenantClient::new(APP.0)
                    .with_secret(APP.1)
                    .with_redirect_uris([REDIRECT]),
            )
            .unwrap();
        Self { tenant }
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.tenant.issuer())
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        headers: &[(http::HeaderName, String)],
        body: Option<(&str, String)>,
    ) -> Reply {
        let mut request = http::Request::builder().method(method).uri(self.url(path));
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let bytes = match body {
            Some((content_type, body)) => {
                request = request.header(CONTENT_TYPE, content_type);
                Bytes::from(body)
            }
            None => Bytes::new(),
        };
        let response = self.tenant.handle(request.body(bytes).unwrap()).await;
        Reply {
            status: response.status(),
            headers: response.headers().clone(),
            body: serde_json::from_slice(response.body()).unwrap_or(Value::Null),
        }
    }

    async fn form(
        &self,
        path: &str,
        client: Option<(&str, &str)>,
        fields: &[(&str, &str)],
    ) -> Reply {
        let headers: Vec<_> = client
            .map(|(id, secret)| (AUTHORIZATION, encode_basic_auth(id, secret)))
            .into_iter()
            .collect();
        self.send(
            Method::POST,
            path,
            &headers,
            Some(("application/x-www-form-urlencoded", query(fields))),
        )
        .await
    }

    async fn call(&self, token: &str, method: Method, path: &str, body: Option<Value>) -> Reply {
        self.send(
            method,
            path,
            &[(AUTHORIZATION, format!("Bearer {token}"))],
            body.map(|body| ("application/json", body.to_string())),
        )
        .await
    }

    /// Requests a code as `client`, sending and keeping `browser`'s cookie,
    /// and returns where the tenant redirected.
    async fn authorize_at(
        &self,
        client: &str,
        browser: Option<&mut Browser>,
        params: &[(&str, &str)],
    ) -> (Reply, String) {
        let verifier = generate_code_verifier();
        let challenge = generate_code_challenge(&verifier);
        let mut pairs = vec![
            ("response_type", "code"),
            ("client_id", client),
            ("redirect_uri", REDIRECT),
            ("scope", "openid offline_access"),
            ("state", "s"),
            ("code_challenge", challenge.as_str()),
            ("code_challenge_method", "S256"),
        ];
        for (name, value) in params {
            pairs.retain(|(key, _)| key != name);
            pairs.push((name, value));
        }
        let cookie = browser.as_ref().and_then(|browser| browser.cookie.clone());
        let headers: Vec<_> = cookie.map(|cookie| (COOKIE, cookie)).into_iter().collect();
        let reply = self
            .send(
                Method::GET,
                &format!("/api/oauth2/authorize?{}", query(&pairs)),
                &headers,
                None,
            )
            .await;
        if let Some(browser) = browser
            && let Some(set) = reply
                .headers
                .get(SET_COOKIE)
                .and_then(|value| value.to_str().ok())
        {
            browser.cookie = set.split(';').next().map(str::to_owned);
        }
        (reply, verifier)
    }

    async fn authorize_tokens(&self, client: (&str, &str), browser: Option<&mut Browser>) -> Value {
        let (reply, verifier) = self.authorize_at(client.0, browser, &[]).await;
        let location = reply
            .headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_owned();
        let code = query_value(&location, "code").unwrap_or_else(|| {
            panic!(
                "authorize answered {} without a code: {location}",
                reply.status
            )
        });
        let tokens = self
            .form(
                "/api/oauth2/token",
                Some(client),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", &verifier),
                ],
            )
            .await;
        assert_eq!(tokens.status, StatusCode::OK, "{}", tokens.body);
        tokens.body
    }

    async fn authorize(&self, client: (&str, &str), browser: Option<&mut Browser>) -> String {
        let tokens = self.authorize_tokens(client, browser).await;
        tokens["access_token"].as_str().unwrap().to_owned()
    }

    async fn introspect(&self, token: &str) -> Value {
        self.form("/api/oauth2/introspect", Some(APP), &[("token", token)])
            .await
            .body
    }

    async fn mint(&self, user_id: &str, organization_id: Option<&str>) -> String {
        let mut request = FakeTenantTokenRequest::new(APP.0, user_id);
        if let Some(organization_id) = organization_id {
            request = request.in_organization(organization_id);
        }
        self.tenant.issue_access_token(request).await.unwrap()
    }

    async fn machine_token(&self, scope: &str, client: (&str, &str)) -> Reply {
        self.form(
            "/api/oauth2/token",
            Some(client),
            &[("grant_type", "client_credentials"), ("scope", scope)],
        )
        .await
    }

    async fn sessions_of(&self, token: &str) -> Vec<Value> {
        let reply = self
            .call(token, Method::GET, "/api/account/sessions", None)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["sessions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    async fn account_status(&self, token: &str) -> StatusCode {
        self.call(token, Method::GET, "/api/account", None)
            .await
            .status
    }

    async fn revoke(&self, token: &str, client: (&str, &str)) {
        let reply = self
            .form("/api/oauth2/revoke", Some(client), &[("token", token)])
            .await;
        assert_eq!(reply.status, StatusCode::OK);
    }

    async fn refresh(&self, refresh_token: &str, client: (&str, &str)) -> Reply {
        self.form(
            "/api/oauth2/token",
            Some(client),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ],
        )
        .await
    }

    fn add_person(&self, user: impl FnOnce(FakeTenantUser) -> FakeTenantUser) -> String {
        let id = new_id();
        let seeded = FakeTenantUser::new(&id, &id).with_email(format!("{id}@example.com"), true);
        self.tenant.add_user(user(seeded)).unwrap();
        id
    }

    fn person(&self) -> String {
        self.add_person(|user| user)
    }

    async fn create_organization(&self, token: &str, name: &str) -> String {
        let slug = format!("{}-{}", name.to_lowercase(), new_id());
        let created = self
            .call(
                token,
                Method::POST,
                "/api/organizations",
                Some(json!({ "name": name, "slug": slug })),
            )
            .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        created.body["id"].as_str().unwrap().to_owned()
    }

    async fn permitted(&self, token: &str, permission: &str) -> bool {
        let reply = self
            .call(
                token,
                Method::POST,
                "/api/check",
                Some(json!({ "permissions": [permission] })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["results"][permission] == json!(true)
    }

    async fn grant_app_role(
        &self,
        manager: &str,
        organization_id: &str,
        user_id: &str,
        role_id: &str,
    ) {
        let granted = self
            .call(
                manager,
                Method::POST,
                &format!("/api/organizations/{organization_id}/members/{user_id}/roles"),
                Some(json!({ "roleId": role_id })),
            )
            .await;
        assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
    }
}

fn current_id(sessions: &[Value]) -> Option<String> {
    sessions
        .iter()
        .find(|session| session["current"] == json!(true))
        .and_then(|session| session["id"].as_str().map(str::to_owned))
}

fn field(sessions: &[Value], name: &str) -> Vec<Value> {
    sessions
        .iter()
        .map(|session| session[name].clone())
        .collect()
}

fn role(slug: &str) -> FakeTenantOrganizationRole {
    FakeTenantOrganizationRole::new(slug, Vec::<String>::new())
}

struct Mapper;

#[async_trait]
impl JwtAccessTokenMapper<FakeTenantTypes> for Mapper {
    async fn client(
        &self,
        claims: &JwtAccessTokenClaims,
    ) -> Result<FakeTenantClient, ServiceError> {
        Ok(FakeTenantClient::new(&claims.client_id))
    }

    async fn user(
        &self,
        _claims: &JwtAccessTokenClaims,
    ) -> Result<Option<FakeTenantUser>, ServiceError> {
        Ok(None)
    }
}

async fn verifies_against_jwks(harness: &Harness, token: &str) -> bool {
    let reader = JwksTokenReader::<FakeTenantTypes, _, _>::new(
        harness.tenant.issuer(),
        [MCP],
        Mapper,
        harness.tenant.clone(),
    )
    .unwrap();
    reader.get_token(token).await.unwrap().is_some()
}

/// The tenant most of the protocol tests share: two people, two
/// organizations, machine clients and grants on two documents.
fn seeded() -> Harness {
    let harness = Harness::on("http://tenant.localhost");
    let tenant = &harness.tenant;
    tenant
        .add_client(
            FakeTenantClient::new("mcp-client")
                .with_redirect_uris(["http://127.0.0.1/callback"])
                .with_jwt_access_tokens(Some(MCP.to_owned())),
        )
        .unwrap();
    tenant
        .add_client(
            FakeTenantClient::machine(
                REPORTER.0,
                REPORTER.1,
                [
                    ORGANIZATIONS_READ,
                    ORGANIZATIONS_WRITE,
                    "identity:users:read",
                ],
            )
            .with_machine_permissions([FakeTenantMachinePermission::ResourceGrantsRead]),
        )
        .unwrap();
    tenant
        .add_client(
            FakeTenantClient::machine(JWT_REPORTER.0, JWT_REPORTER.1, [ORGANIZATIONS_READ])
                .with_jwt_access_tokens(Some(MCP.to_owned())),
        )
        .unwrap();
    tenant
        .add_user(
            FakeTenantUser::new("ada", "ada")
                .with_name("Ada Lovelace")
                .with_email("ada@example.com", true)
                .with_permissions(["documents:read"]),
        )
        .unwrap();
    tenant.add_user(FakeTenantUser::new("bob", "bob")).unwrap();
    tenant
        .add_organization(FakeTenantOrganization::new("org-acme", "acme"))
        .unwrap();
    tenant
        .add_organization(FakeTenantOrganization::new("org-globex", "globex"))
        .unwrap();
    tenant
        .add_member(
            "org-acme",
            "ada",
            FakeTenantMembership::new()
                .with_roles(["editor"])
                .with_permissions(["notes:write"]),
        )
        .unwrap();
    tenant
        .add_member(
            "org-globex",
            "ada",
            FakeTenantMembership::new().with_permissions(["notes:delete"]),
        )
        .unwrap();
    tenant
        .add_member("org-acme", "bob", FakeTenantMembership::new())
        .unwrap();
    tenant.register_resource_type("document");
    tenant.grant(FakeTenantGrant::new(
        "document",
        "doc-1",
        FakeTenantSubject::User("bob".to_owned()),
        ["documents:read"],
    ));
    tenant.grant(FakeTenantGrant::new(
        "document",
        "doc-2",
        FakeTenantSubject::Organization("org-acme".to_owned()),
        ["documents:write"],
    ));
    harness
}

async fn grants_on(harness: &Harness, id: &str) -> Vec<Value> {
    let issued = harness.machine_token(ORGANIZATIONS_READ, REPORTER).await;
    let token = issued.body["access_token"].as_str().unwrap();
    let reply = harness
        .call(
            token,
            Method::GET,
            &format!("/api/resource-grants?type=document&id={id}"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    reply.body["grants"].as_array().cloned().unwrap_or_default()
}

#[test]
fn refuses_a_machine_client_that_states_no_scope_allowlist() {
    let harness = seeded();
    let error = harness
        .tenant
        .add_client(
            FakeTenantClient::new("unbounded")
                .with_secret("unbounded-secret")
                .with_grants([GrantType::ClientCredentials]),
        )
        .unwrap_err();
    assert!(error.to_string().contains("scopes"), "{error}");
}

#[test]
fn issues_a_machine_token_the_allowlisted_scopes_and_none_outside() {
    block_on(async {
        let harness = seeded();
        let both = format!("{ORGANIZATIONS_READ} {ORGANIZATIONS_WRITE}");
        let issued = harness.machine_token(&both, REPORTER).await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
        assert_eq!(issued.body["scope"], json!(both));
        let outside = harness.machine_token("identity:users:read", REPORTER).await;
        assert_eq!(outside.status, StatusCode::BAD_REQUEST);
        assert_eq!(outside.body["error"], json!("invalid_scope"));
    });
}

#[test]
fn mints_a_machine_jwt_naming_the_client_as_its_subject() {
    block_on(async {
        let harness = seeded();
        let issued = harness
            .machine_token(ORGANIZATIONS_READ, JWT_REPORTER)
            .await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
        let token = issued.body["access_token"].as_str().unwrap();
        assert!(
            verifies_against_jwks(&harness, token).await,
            "the machine JWT did not verify against the tenant's JWKS"
        );
        let claims = payload(token);
        assert_eq!(claims["sub"], json!(JWT_REPORTER.0));
        assert_eq!(claims["client_id"], json!(JWT_REPORTER.0));
        assert_eq!(claims["scope"], json!(ORGANIZATIONS_READ));
        assert!(
            claims.get("permissions").is_none(),
            "a machine token holds no permissions"
        );
        assert!(
            claims.get("username").is_none(),
            "a machine token names no person"
        );
    });
}

#[test]
fn refuses_a_machine_token_an_oidc_scope_even_when_listed() {
    block_on(async {
        let harness = seeded();
        let listed = ("oidc-listed", "oidc-listed-secret");
        harness
            .tenant
            .add_client(FakeTenantClient::machine(
                listed.0,
                listed.1,
                [ORGANIZATIONS_READ, "openid"],
            ))
            .unwrap();
        let refused = harness.machine_token("openid", listed).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{}", refused.body);
        assert_eq!(refused.body["error"], json!("invalid_scope"));
    });
}

#[test]
fn refuses_client_credentials_to_a_public_client_as_failed_authentication() {
    block_on(async {
        let harness = seeded();
        harness
            .tenant
            .add_client(
                FakeTenantClient::new("public-interactive")
                    .with_redirect_uris(["http://public.localhost/callback"]),
            )
            .unwrap();
        let reply = harness
            .form(
                "/api/oauth2/token",
                None,
                &[
                    ("grant_type", "client_credentials"),
                    ("client_id", "public-interactive"),
                    ("scope", ORGANIZATIONS_READ),
                ],
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED, "{}", reply.body);
        assert_eq!(reply.body["error"], json!("invalid_client"));
    });
}

#[test]
fn refuses_a_public_client_introspecting_even_its_own_token() {
    block_on(async {
        let harness = seeded();
        harness
            .tenant
            .add_client(
                FakeTenantClient::new("public-app")
                    .with_redirect_uris(["http://public.localhost/callback"]),
            )
            .unwrap();
        let token = harness
            .tenant
            .issue_access_token(FakeTenantTokenRequest::new("public-app", "ada"))
            .await
            .unwrap();
        let reply = harness
            .form(
                "/api/oauth2/introspect",
                None,
                &[("client_id", "public-app"), ("token", &token)],
            )
            .await;
        assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
        assert_eq!(reply.body["error"], "invalid_client");
    });
}

#[test]
fn lists_the_grants_on_one_resource_in_role_name_order() {
    block_on(async {
        let harness = seeded();
        let tenant = &harness.tenant;
        tenant
            .define_organization_role(role("zeta-reviewer").with_name("Zeta"))
            .unwrap();
        tenant
            .define_organization_role(role("alpha-reader").with_name("alpha"))
            .unwrap();
        tenant.grant(
            FakeTenantGrant::new(
                "document",
                "doc-ordered",
                FakeTenantSubject::User("ada".to_owned()),
                ["documents:comment"],
            )
            .with_role("zeta-reviewer"),
        );
        tenant.grant(
            FakeTenantGrant::new(
                "document",
                "doc-ordered",
                FakeTenantSubject::User("bob".to_owned()),
                ["documents:read"],
            )
            .with_role("alpha-reader"),
        );
        let names = field(&grants_on(&harness, "doc-ordered").await, "roleName");
        assert_eq!(names, [json!("alpha"), json!("Zeta")]);
    });
}

#[test]
fn lists_a_grant_of_a_built_in_tier_with_no_role_id() {
    block_on(async {
        let harness = seeded();
        harness.tenant.grant(
            FakeTenantGrant::new(
                "document",
                "doc-5",
                FakeTenantSubject::User("bob".to_owned()),
                ["documents:read"],
            )
            .with_role("member"),
        );
        let held = grants_on(&harness, "doc-5").await.remove(0);
        assert_eq!(held["builtInRole"], json!("member"));
        assert_eq!(held["roleId"], Value::Null);
        assert_eq!(held["roleSlug"], json!("member"));
        assert_eq!(held["roleName"], json!("Member"));
    });
}

#[test]
fn lists_a_grant_under_its_role_or_a_slug_built_from_its_permissions() {
    block_on(async {
        let harness = seeded();
        harness
            .tenant
            .define_organization_role(role("reviewer").with_name("Reviewer"))
            .unwrap();
        for id in ["doc-3", "doc-4"] {
            harness.tenant.grant(
                FakeTenantGrant::new(
                    "document",
                    id,
                    FakeTenantSubject::User("bob".to_owned()),
                    ["documents:read", "documents:comment"],
                )
                .with_role("reviewer"),
            );
        }
        let derived = grants_on(&harness, "doc-1").await.remove(0);
        assert_eq!(derived["roleSlug"], json!("documents-read"));
        assert_eq!(derived["roleName"], json!("documents-read"));
        let named = grants_on(&harness, "doc-3").await.remove(0);
        assert_eq!(named["roleSlug"], json!("reviewer"));
        assert_eq!(named["roleName"], json!("Reviewer"));
        let same_role = grants_on(&harness, "doc-4").await.remove(0);
        assert_eq!(same_role["roleId"], named["roleId"]);
        assert_ne!(
            derived["roleId"], named["roleId"],
            "each role has an id of its own"
        );
    });
}

#[test]
fn lists_a_grant_of_a_defined_role_under_its_own_id() {
    block_on(async {
        let harness = seeded();
        let role_id = harness
            .tenant
            .define_organization_role(role("document-reviewer").with_name("Document reviewer"))
            .unwrap();
        harness.tenant.grant(
            FakeTenantGrant::new(
                "document",
                "doc-reviewed",
                FakeTenantSubject::User("bob".to_owned()),
                ["documents:read"],
            )
            .with_role("document-reviewer"),
        );
        let listed = grants_on(&harness, "doc-reviewed").await.remove(0);
        assert_eq!(listed["roleId"], json!(role_id));
        assert_eq!(listed["roleName"], json!("Document reviewer"));
    });
}

#[test]
fn advertises_its_endpoints_on_the_issuer_it_was_given() {
    block_on(async {
        let harness = seeded();
        let metadata = harness
            .send(
                Method::GET,
                "/.well-known/oauth-authorization-server",
                &[],
                None,
            )
            .await
            .body;
        assert_eq!(metadata["issuer"], json!(harness.tenant.issuer()));
        assert_eq!(
            metadata["introspection_endpoint"],
            json!(harness.url("/api/oauth2/introspect"))
        );
        assert_eq!(metadata["jwks_uri"], json!(harness.url("/api/oauth2/jwks")));
    });
}

#[test]
fn adds_the_organization_picked_at_sign_in_and_only_that_one() {
    block_on(async {
        let harness = seeded();
        harness.tenant.sign_in_as(
            Some("ada"),
            FakeTenantSignIn::new().in_organization("org-acme"),
        );
        let token = harness.authorize(APP, None).await;
        let claims = harness.introspect(&token).await;
        assert_eq!(claims["org_id"], json!("org-acme"));
        assert_eq!(claims["org_slug"], json!("acme"));
        assert_eq!(claims["org_roles"], json!(["editor"]));
        let mut permissions: Vec<&str> = claims["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        permissions.sort_unstable();
        assert_eq!(permissions, ["documents:read", "notes:write"]);
    });
}

#[test]
fn refuses_an_organization_parameter_naming_one_the_person_has_not_joined() {
    block_on(async {
        let harness = seeded();
        harness
            .tenant
            .sign_in_as(Some("bob"), FakeTenantSignIn::new());
        let (reply, _) = harness
            .authorize_at(APP.0, None, &[("organization", "globex")])
            .await;
        let location = reply.headers.get(LOCATION).unwrap().to_str().unwrap();
        assert_eq!(
            query_value(location, "error").as_deref(),
            Some("invalid_request")
        );
        assert_eq!(query_value(location, "code"), None);
    });
}

#[test]
fn issues_no_code_when_nobody_is_signed_in() {
    block_on(async {
        let harness = seeded();
        harness.tenant.sign_in_as(None, FakeTenantSignIn::new());
        let (reply, _) = harness.authorize_at(APP.0, None, &[]).await;
        let location = reply
            .headers
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default();
        assert_eq!(
            query_value(location, "code"),
            None,
            "answered {} {location}",
            reply.status
        );
    });
}

#[test]
fn serves_userinfo_for_the_signed_in_person() {
    block_on(async {
        let harness = seeded();
        harness
            .tenant
            .sign_in_as(Some("ada"), FakeTenantSignIn::new());
        let (reply, verifier) = harness
            .authorize_at(
                APP.0,
                None,
                &[("scope", "openid profile email offline_access")],
            )
            .await;
        let location = reply.headers.get(LOCATION).unwrap().to_str().unwrap();
        let code = query_value(location, "code").unwrap();
        let tokens = harness
            .form(
                "/api/oauth2/token",
                Some(APP),
                &[
                    ("grant_type", "authorization_code"),
                    ("code", &code),
                    ("redirect_uri", REDIRECT),
                    ("code_verifier", &verifier),
                ],
            )
            .await;
        let token = tokens.body["access_token"].as_str().unwrap();
        let claims = harness
            .call(token, Method::GET, "/api/oauth2/userinfo", None)
            .await
            .body;
        assert_eq!(claims["sub"], json!("ada"));
        assert_eq!(claims["name"], json!("Ada Lovelace"));
        assert_eq!(claims["email"], json!("ada@example.com"));
        assert_eq!(claims["email_verified"], json!(true));
    });
}

#[test]
fn mints_jwt_access_tokens_a_resource_server_verifies() {
    block_on(async {
        let harness = seeded();
        let token = harness
            .tenant
            .issue_access_token(
                FakeTenantTokenRequest::new("mcp-client", "ada").in_organization("org-acme"),
            )
            .await
            .unwrap();
        assert!(
            verifies_against_jwks(&harness, &token).await,
            "the JWT did not verify against the tenant's JWKS"
        );
        let claims = payload(&token);
        assert_eq!(claims["aud"], json!(MCP));
        assert_eq!(claims["org_id"], json!("org-acme"));
        let mut permissions: Vec<&str> = claims["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        permissions.sort_unstable();
        assert_eq!(permissions, ["documents:read", "notes:write"]);
    });
}

/// The tenant the organization and account tests share: the app and a
/// third-party partner.
fn accounts() -> Harness {
    accounts_with(FakeTenantOptions::new("http://tenant.localhost"))
}

fn accounts_with(options: FakeTenantOptions) -> Harness {
    let harness = Harness::with(options);
    harness
        .tenant
        .add_client(
            FakeTenantClient::new(PARTNER.0)
                .with_secret(PARTNER.1)
                .with_redirect_uris([REDIRECT])
                .with_client_type(FakeTenantClientType::ThirdParty),
        )
        .unwrap();
    harness
}

#[test]
fn gives_a_membership_seeded_without_roles_the_member_tier() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        let organization_id = new_id();
        harness
            .tenant
            .add_organization(FakeTenantOrganization::new(
                &organization_id,
                format!("o-{person}"),
            ))
            .unwrap();
        let token = harness.mint(&person, None).await;
        for membership in [
            FakeTenantMembership::new(),
            FakeTenantMembership::new().with_roles(Vec::<String>::new()),
        ] {
            harness
                .tenant
                .add_member(&organization_id, &person, membership)
                .unwrap();
            let reply = harness
                .call(&token, Method::GET, "/api/memberships", None)
                .await;
            assert_eq!(
                field(reply.body["memberships"].as_array().unwrap(), "roles"),
                [json!(["member"])]
            );
        }
    });
}

#[test]
fn starts_a_login_session_for_every_sign_in_in_its_own_browser() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        harness
            .tenant
            .sign_in_as(Some(&person), FakeTenantSignIn::new());
        let first = harness.authorize(APP, Some(&mut Browser::default())).await;
        let second = harness.authorize(APP, Some(&mut Browser::default())).await;
        let third = harness.authorize(APP, None).await;
        assert_eq!(harness.sessions_of(&third).await.len(), 3);
        let mut currents = Vec::new();
        for token in [&first, &second, &third] {
            assert_eq!(
                harness.account_status(token).await,
                StatusCode::OK,
                "a sign-in in another browser revoked this one's credential"
            );
            currents.push(current_id(&harness.sessions_of(token).await));
        }
        currents.sort();
        currents.dedup();
        assert_eq!(currents.len(), 3);
    });
}

#[test]
fn continues_a_browsers_login_session_while_it_is_the_chosen_persons() {
    block_on(async {
        let harness = accounts();
        let ada = harness.person();
        let bob = harness.person();
        let mut browser = Browser::default();
        harness
            .tenant
            .sign_in_as(Some(&ada), FakeTenantSignIn::new());
        let ada_first = harness.authorize(APP, Some(&mut browser)).await;
        assert!(
            browser.cookie.is_some(),
            "a sign-in set no login-session cookie"
        );
        let ada_again = harness.authorize(APP, Some(&mut browser)).await;
        let ada_sessions = harness.sessions_of(&ada_again).await;
        assert_eq!(ada_sessions.len(), 1);
        assert_eq!(
            harness.account_status(&ada_first).await,
            StatusCode::UNAUTHORIZED,
            "the same browser signed in again and left its earlier credential live"
        );

        harness
            .tenant
            .sign_in_as(Some(&bob), FakeTenantSignIn::new());
        let as_bob = harness.authorize(APP, Some(&mut browser)).await;
        assert_eq!(harness.sessions_of(&as_bob).await.len(), 1);
        assert_eq!(
            field(&harness.sessions_of(&ada_again).await, "id"),
            field(&ada_sessions, "id"),
            "another person's sign-in in this browser ended or joined ada's session"
        );

        harness
            .tenant
            .sign_in_as(Some(&ada), FakeTenantSignIn::new());
        let ada_returns = harness.authorize(APP, Some(&mut browser)).await;
        let returned = harness.sessions_of(&ada_returns).await;
        assert_eq!(returned.len(), 2);
        assert_ne!(
            current_id(&returned),
            ada_sessions[0]["id"].as_str().map(str::to_owned),
            "a cookie naming bob's session continued ada's"
        );
    });
}

#[test]
fn starts_a_new_login_session_when_the_browsers_has_ended() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        let mut browser = Browser::default();
        harness
            .tenant
            .sign_in_as(Some(&person), FakeTenantSignIn::new());
        let ended = harness.authorize(APP, Some(&mut browser)).await;
        let ended_session = harness.sessions_of(&ended).await[0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        let elsewhere = harness.authorize(APP, None).await;
        let revoked = harness
            .call(
                &elsewhere,
                Method::DELETE,
                &format!("/api/account/sessions/{ended_session}"),
                None,
            )
            .await;
        assert_eq!(revoked.status, StatusCode::NO_CONTENT);
        let again = harness.authorize(APP, Some(&mut browser)).await;
        let listed = harness.sessions_of(&again).await;
        assert_eq!(listed.len(), 2);
        assert!(!field(&listed, "id").contains(&json!(ended_session)));
    });
}

#[test]
fn names_a_cookie_secure_only_on_an_https_issuer() {
    block_on(async {
        let mut attributes = Vec::new();
        for issuer in ["https://tenant.test", "http://tenant.localhost"] {
            let harness = Harness::on(issuer);
            let person = harness.person();
            harness
                .tenant
                .sign_in_as(Some(&person), FakeTenantSignIn::new());
            let (reply, _) = harness
                .authorize_at(APP.0, None, &[("scope", "openid")])
                .await;
            let cookie = reply
                .headers
                .get(SET_COOKIE)
                .unwrap()
                .to_str()
                .unwrap()
                .to_owned();
            attributes.push(
                cookie
                    .split("; ")
                    .skip(1)
                    .map(str::to_owned)
                    .collect::<Vec<_>>(),
            );
        }
        assert_eq!(
            attributes[0],
            ["Path=/", "HttpOnly", "SameSite=Lax", "Secure"]
        );
        assert_eq!(attributes[1], ["Path=/", "HttpOnly", "SameSite=Lax"]);
    });
}

#[test]
fn reports_each_browsers_device_and_revokes_its_earlier_credential() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        let mut phone = Browser::default();
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new()
                .with_user_agent("Phone Browser")
                .with_ip_address("192.0.2.10"),
        );
        let on_phone = harness.authorize(APP, Some(&mut phone)).await;
        let again_on_phone = harness.authorize(APP, Some(&mut phone)).await;
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Laptop Browser"),
        );
        let on_laptop = harness.authorize(APP, None).await;
        let listed = harness.sessions_of(&on_laptop).await;
        assert_eq!(
            field(&listed, "userAgent"),
            [json!("Laptop Browser"), json!("Phone Browser")]
        );
        assert_eq!(
            field(&listed, "ipAddress"),
            [Value::Null, json!("192.0.2.10")]
        );
        assert_eq!(
            current_id(&harness.sessions_of(&again_on_phone).await),
            listed[1]["id"].as_str().map(str::to_owned)
        );
        let replaced = harness
            .call(&on_phone, Method::GET, "/api/account/sessions", None)
            .await;
        assert_eq!(
            replaced.status,
            StatusCode::UNAUTHORIZED,
            "a second sign-in in the same browser left the first credential live"
        );
    });
}

#[test]
fn keeps_a_third_party_apps_credentials_apart_from_their_login_session() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        let mut phone_browser = Browser::default();
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Phone Browser"),
        );
        let first_party = harness.authorize(APP, Some(&mut phone_browser)).await;
        let third_party = harness.authorize(PARTNER, Some(&mut phone_browser)).await;
        let phone = harness.sessions_of(&first_party).await[0]["id"]
            .as_str()
            .unwrap()
            .to_owned();
        assert_eq!(
            current_id(&harness.sessions_of(&third_party).await),
            Some(phone.clone()),
            "a third-party credential names the session it came from as current"
        );
        let first_party_again = harness.authorize(APP, Some(&mut phone_browser)).await;
        assert_eq!(
            harness.account_status(&first_party).await,
            StatusCode::UNAUTHORIZED,
            "a first-party sign-in in the same browser left its predecessor live"
        );
        assert_eq!(
            harness.account_status(&third_party).await,
            StatusCode::OK,
            "a first-party sign-in revoked a third-party credential"
        );

        harness.revoke(&third_party, PARTNER).await;
        assert_eq!(
            field(&harness.sessions_of(&first_party_again).await, "id"),
            [json!(phone)],
            "revoking a third-party credential ended the login session"
        );

        let partner_again = harness.authorize(PARTNER, Some(&mut phone_browser)).await;
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Laptop Browser"),
        );
        let on_laptop = harness.authorize(APP, None).await;
        let ended = harness
            .call(
                &on_laptop,
                Method::DELETE,
                &format!("/api/account/sessions/{phone}"),
                None,
            )
            .await;
        assert_eq!(ended.status, StatusCode::NO_CONTENT);
        assert_eq!(
            harness.account_status(&first_party_again).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            harness.account_status(&partner_again).await,
            StatusCode::OK,
            "ending the login session revoked a third-party credential"
        );
    });
}

#[test]
fn leaves_a_login_session_alone_when_another_app_presents_its_tokens() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        harness
            .tenant
            .sign_in_as(Some(&person), FakeTenantSignIn::new());
        let issued = harness.authorize_tokens(APP, None).await;
        let refresh_token = issued["refresh_token"].as_str().unwrap();
        harness.revoke(refresh_token, PARTNER).await;
        let refreshed = harness.refresh(refresh_token, PARTNER).await;
        assert!(
            !refreshed.status.is_success(),
            "another app refreshed this app's token"
        );
        assert_eq!(
            harness
                .sessions_of(issued["access_token"].as_str().unwrap())
                .await
                .len(),
            1
        );
    });
}

#[test]
fn ends_the_login_session_when_a_replayed_refresh_token_revokes_its_family() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Phone Browser"),
        );
        let issued = harness.authorize_tokens(APP, None).await;
        let refresh_token = issued["refresh_token"].as_str().unwrap();
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Laptop Browser"),
        );
        let on_laptop = harness.authorize(APP, None).await;
        let rotated = harness.refresh(refresh_token, APP).await;
        assert_eq!(rotated.status, StatusCode::OK);
        assert_eq!(harness.sessions_of(&on_laptop).await.len(), 2);

        let replayed = harness.refresh(refresh_token, APP).await;
        assert_eq!(replayed.status, StatusCode::BAD_REQUEST);
        let successor = rotated.body["access_token"].as_str().unwrap();
        assert_eq!(
            harness.account_status(successor).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            field(&harness.sessions_of(&on_laptop).await, "userAgent"),
            [json!("Laptop Browser")],
            "a revoked family left its login session listed"
        );
    });
}

#[test]
fn signs_the_person_in_again_when_their_login_was_ended_elsewhere() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Phone Browser"),
        );
        let on_phone = harness.authorize(APP, None).await;
        let phone_session = harness.sessions_of(&on_phone).await[0]["id"].clone();
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Laptop Browser"),
        );
        let on_laptop = harness.authorize(APP, None).await;
        let ended = harness
            .call(
                &on_laptop,
                Method::DELETE,
                &format!("/api/account/sessions/{}", phone_session.as_str().unwrap()),
                None,
            )
            .await;
        assert_eq!(ended.status, StatusCode::NO_CONTENT);
        harness.tenant.sign_in_as(
            Some(&person),
            FakeTenantSignIn::new().with_user_agent("Phone Browser"),
        );
        let listed = harness
            .sessions_of(&harness.authorize(APP, None).await)
            .await;
        assert_eq!(listed.len(), 2);
        assert!(!field(&listed, "id").contains(&phone_session));
    });
}

#[test]
fn gives_a_minted_access_token_no_login_session() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        harness
            .tenant
            .sign_in_as(Some(&person), FakeTenantSignIn::new());
        harness.authorize(APP, None).await;
        let minted = harness.mint(&person, None).await;
        assert_eq!(
            field(&harness.sessions_of(&minted).await, "current"),
            [json!(false)]
        );
        let refused = harness
            .call(
                &minted,
                Method::POST,
                "/api/account/sessions/revoke-others",
                None,
            )
            .await;
        assert_eq!(refused.status, StatusCode::CONFLICT);
        assert_eq!(refused.body["reason"], json!("current_session_required"));
    });
}

#[test]
fn answers_the_metadata_bucket_a_person_was_seeded_with() {
    block_on(async {
        let harness = accounts();
        let mut metadata = Map::new();
        metadata.insert("plan".to_owned(), json!("trial"));
        let person = harness.add_person(|user| user.with_user_metadata(metadata));
        let token = harness.mint(&person, None).await;
        let reply = harness
            .call(&token, Method::GET, "/api/account", None)
            .await;
        assert_eq!(reply.body, json!({ "userMetadata": { "plan": "trial" } }));
    });
}

#[test]
fn refuses_a_metadata_bucket_larger_than_sixteen_kilobytes() {
    block_on(async {
        let harness = accounts();
        let person = harness.person();
        let token = harness.mint(&person, None).await;
        let reply = harness
            .call(
                &token,
                Method::PATCH,
                "/api/account",
                Some(json!({ "userMetadata": { "notes": "x".repeat(16 * 1024) } })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    });
}

#[test]
fn offers_a_defined_organization_role_under_its_name() {
    block_on(async {
        let harness = accounts();
        harness
            .tenant
            .define_organization_role(role("reviewer").with_name("Reviewer"))
            .unwrap();
        let owner = harness.person();
        let invitee = harness.person();
        let owner_token = harness.mint(&owner, None).await;
        let organization_id = harness.create_organization(&owner_token, "Reviewed").await;
        let roles = harness
            .call(
                &owner_token,
                Method::GET,
                &format!("/api/organizations/{organization_id}/member-roles"),
                None,
            )
            .await;
        assert!(
            roles
                .body
                .as_array()
                .unwrap()
                .iter()
                .any(|role| role["slug"] == json!("reviewer") && role["name"] == json!("Reviewer"))
        );
        let offered = harness
            .call(
                &owner_token,
                Method::POST,
                &format!("/api/organizations/{organization_id}/invitations"),
                Some(json!({ "email": format!("{invitee}@example.com"), "role": "reviewer" })),
            )
            .await;
        assert_eq!(offered.status, StatusCode::CREATED);
        let invitee_token = harness.mint(&invitee, None).await;
        let waiting = harness
            .call(
                &invitee_token,
                Method::GET,
                "/api/organizations/offers",
                None,
            )
            .await;
        assert_eq!(
            field(waiting.body["offers"].as_array().unwrap(), "roleName"),
            [json!("Reviewer")]
        );
    });
}

#[test]
fn refuses_to_define_a_role_that_shadows_a_built_in_tier() {
    let harness = accounts();
    assert!(
        harness
            .tenant
            .define_organization_role(role("owner"))
            .is_err()
    );
}

#[test]
fn pages_the_members_listing_twenty_at_a_time_by_default() {
    block_on(async {
        let harness = accounts();
        let organization_id = new_id();
        harness
            .tenant
            .add_organization(FakeTenantOrganization::new(
                &organization_id,
                format!("big-{organization_id}"),
            ))
            .unwrap();
        let people: Vec<String> = (0..25).map(|_| harness.person()).collect();
        for person in &people {
            harness
                .tenant
                .add_member(&organization_id, person, FakeTenantMembership::new())
                .unwrap();
        }
        let token = harness.mint(&people[0], Some(&organization_id)).await;
        let page_at = |cursor: Option<String>| {
            let path = match cursor {
                Some(cursor) => format!(
                    "/api/organizations/{organization_id}/members?{}",
                    query(&[("cursor", &cursor)])
                ),
                None => format!("/api/organizations/{organization_id}/members"),
            };
            let harness = &harness;
            let token = token.clone();
            async move { harness.call(&token, Method::GET, &path, None).await.body }
        };
        let first = page_at(None).await;
        assert_eq!(first["data"].as_array().unwrap().len(), 20);
        assert_eq!(first["hasMore"], json!(true));
        assert_eq!(first["cursors"]["prev"], Value::Null);
        let second = page_at(first["cursors"]["next"].as_str().map(str::to_owned)).await;
        assert_eq!(second["data"].as_array().unwrap().len(), 5);
        assert_eq!(second["hasMore"], json!(false));
        let mut listed: Vec<Value> = field(first["data"].as_array().unwrap(), "userId");
        listed.extend(field(second["data"].as_array().unwrap(), "userId"));
        let mut listed: Vec<String> = listed
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        listed.sort();
        let mut expected = people.clone();
        expected.sort();
        assert_eq!(listed, expected);
        let back = page_at(second["cursors"]["prev"].as_str().map(str::to_owned)).await;
        assert_eq!(back["data"], first["data"]);
    });
}

#[test]
fn withdraws_its_offers_when_an_organization_is_deleted() {
    block_on(async {
        let harness = accounts();
        let owner = harness.person();
        let invitee = harness.person();
        let owner_token = harness.mint(&owner, None).await;
        let organization_id = harness.create_organization(&owner_token, "Doomed").await;
        let offered = harness
            .call(
                &owner_token,
                Method::POST,
                &format!("/api/organizations/{organization_id}/invitations"),
                Some(json!({ "email": format!("{invitee}@example.com"), "role": "member" })),
            )
            .await;
        let deleted = harness
            .call(
                &owner_token,
                Method::DELETE,
                &format!("/api/organizations/{organization_id}"),
                None,
            )
            .await;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT);
        let invitee_token = harness.mint(&invitee, None).await;
        let waiting = harness
            .call(
                &invitee_token,
                Method::GET,
                "/api/organizations/offers",
                None,
            )
            .await;
        assert_eq!(waiting.body["offers"], json!([]));
        let offer_id = offered.body["membership"]["id"].as_str().unwrap();
        let accepted = harness
            .call(
                &invitee_token,
                Method::POST,
                &format!("/api/organizations/offers/{offer_id}/accept"),
                None,
            )
            .await;
        assert_eq!(accepted.body["status"], json!("invalid"));
    });
}

#[test]
fn stores_a_return_to_on_a_registered_origin_or_its_own_host() {
    block_on(async {
        let harness = accounts();
        let owner_token = harness.mint(&harness.person(), None).await;
        let organization_id = harness.create_organization(&owner_token, "Returning").await;
        for return_to in ["http://app.localhost/welcome", "/organization-invite"] {
            let offered = harness
                .call(
                    &owner_token,
                    Method::POST,
                    &format!("/api/organizations/{organization_id}/invitations"),
                    Some(json!({
                        "email": format!("{}@example.com", new_id()),
                        "role": "member",
                        "return_to": return_to,
                    })),
                )
                .await;
            assert_eq!(offered.status, StatusCode::CREATED, "{}", offered.body);
            assert_eq!(offered.body["invitation"]["returnTo"], json!(return_to));
        }
    });
}

#[test]
fn refuses_an_invitation_listing_filtered_by_an_unknown_status() {
    block_on(async {
        let harness = accounts();
        let owner_token = harness.mint(&harness.person(), None).await;
        let organization_id = harness.create_organization(&owner_token, "Filtered").await;
        let reply = harness
            .call(
                &owner_token,
                Method::GET,
                &format!("/api/organizations/{organization_id}/invitations?status=accepted"),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    });
}

#[test]
fn answers_an_invitation_older_than_seven_days_as_expired() {
    block_on(async {
        let clock = Arc::new(ManualClock::new(SystemTime::now()));
        let harness = accounts_with(
            FakeTenantOptions::new("http://tenant.localhost").with_clock(clock.clone()),
        );
        let address = format!("{}@example.com", new_id());
        let owner_token = harness.mint(&harness.person(), None).await;
        let organization_id = harness.create_organization(&owner_token, "Expiring").await;
        let offered = harness
            .call(
                &owner_token,
                Method::POST,
                &format!("/api/organizations/{organization_id}/invitations"),
                Some(json!({ "email": address, "role": "member" })),
            )
            .await;
        let holder = harness.add_person(|user| user.with_email(address.clone(), true));
        clock.advance(8 * DAY);
        let holder_token = harness.mint(&holder, None).await;
        let waiting = harness
            .call(
                &holder_token,
                Method::GET,
                "/api/organizations/offers",
                None,
            )
            .await;
        assert_eq!(
            waiting.body["offers"],
            json!([]),
            "an expired invitation was offered"
        );
        let invitation_id = offered.body["invitation"]["id"].as_str().unwrap();
        let accepted = harness
            .call(
                &holder_token,
                Method::POST,
                &format!("/api/organizations/offers/{invitation_id}/accept"),
                None,
            )
            .await;
        assert_eq!(accepted.body["status"], json!("expired"));
    });
}

#[test]
fn refuses_to_link_an_account_to_a_person_it_does_not_know() {
    let harness = accounts();
    assert!(
        harness
            .tenant
            .link_account("nobody", FakeTenantLinkedAccount::new("github"))
            .is_err()
    );
}

#[test]
fn keeps_a_defined_roles_id_across_redefinition() {
    block_on(async {
        let harness = accounts();
        let slug = format!("auditor-{}", new_id());
        let permission = format!("audits:read-{}", new_id());
        let role_id = harness
            .tenant
            .define_organization_role(role(&slug).with_name("Auditor"))
            .unwrap();
        let owner = harness.person();
        let member = harness.person();
        let owner_token = harness.mint(&owner, None).await;
        let organization_id = harness.create_organization(&owner_token, "Audited").await;
        harness
            .tenant
            .add_member(&organization_id, &member, FakeTenantMembership::new())
            .unwrap();
        harness
            .grant_app_role(&owner_token, &organization_id, &member, &role_id)
            .await;
        let member_token = harness.mint(&member, Some(&organization_id)).await;
        assert!(!harness.permitted(&member_token, &permission).await);

        let redefined = harness
            .tenant
            .define_organization_role(FakeTenantOrganizationRole::new(&slug, [&permission]))
            .unwrap();
        assert_eq!(redefined, role_id);
        assert!(
            harness.permitted(&member_token, &permission).await,
            "a holder kept the role's earlier permissions"
        );
        let roles = harness
            .call(
                &owner_token,
                Method::GET,
                &format!("/api/organizations/{organization_id}/member-roles"),
                None,
            )
            .await;
        let ours: Vec<Value> = roles
            .body
            .as_array()
            .unwrap()
            .iter()
            .filter(|role| role["slug"] == json!(slug))
            .cloned()
            .collect();
        assert_eq!(ours, [json!({ "id": role_id, "slug": slug, "name": slug })]);
    });
}

#[test]
fn defines_a_role_under_a_given_id_and_refuses_a_conflicting_one() {
    let harness = accounts();
    let id = new_id();
    let given = format!("given-{id}");
    assert_eq!(
        harness
            .tenant
            .define_organization_role(role(&given).with_id(&id))
            .unwrap(),
        id
    );
    let error = harness
        .tenant
        .define_organization_role(role(&given).with_id(new_id()))
        .unwrap_err();
    assert!(error.to_string().contains(&id), "{error}");
    let error = harness
        .tenant
        .define_organization_role(role(&format!("taken-{id}")).with_id(&id))
        .unwrap_err();
    assert!(error.to_string().contains(&id), "{error}");
}

#[test]
fn answers_a_granted_roles_permissions_only_in_its_organization() {
    block_on(async {
        let harness = accounts();
        let permission = format!("ledgers:close-{}", new_id());
        let role_id = harness
            .tenant
            .define_organization_role(FakeTenantOrganizationRole::new(
                format!("closer-{}", new_id()),
                [&permission],
            ))
            .unwrap();
        let owner = harness.person();
        let member = harness.person();
        let owner_token = harness.mint(&owner, None).await;
        let here = harness.create_organization(&owner_token, "Here").await;
        let there = harness.create_organization(&owner_token, "There").await;
        harness
            .tenant
            .add_member(&here, &member, FakeTenantMembership::new())
            .unwrap();
        harness
            .tenant
            .add_member(&there, &member, FakeTenantMembership::new())
            .unwrap();
        harness
            .grant_app_role(&owner_token, &here, &member, &role_id)
            .await;
        assert!(
            harness
                .permitted(&harness.mint(&member, Some(&here)).await, &permission)
                .await
        );
        assert!(
            !harness
                .permitted(&harness.mint(&member, Some(&there)).await, &permission)
                .await
        );
        assert!(
            !harness
                .permitted(&harness.mint(&member, None).await, &permission)
                .await
        );
    });
}

#[test]
fn stops_conferring_a_deregistered_key_from_every_source() {
    block_on(async {
        let harness = accounts();
        let gone = format!("vaults:open-{}", new_id());
        let kept = format!("vaults:list-{}", new_id());
        let vault = new_id();
        harness.tenant.register_resource_type("vault");
        let role_id = harness
            .tenant
            .define_organization_role(FakeTenantOrganizationRole::new(
                format!("keyholder-{}", new_id()),
                [&gone, &kept],
            ))
            .unwrap();
        let owner = harness.person();
        let member = harness.add_person(|user| user.with_permissions([&gone]));
        let owner_token = harness.mint(&owner, None).await;
        let organization_id = harness.create_organization(&owner_token, "Vaulted").await;
        harness
            .tenant
            .add_member(
                &organization_id,
                &member,
                FakeTenantMembership::new().with_permissions([&gone]),
            )
            .unwrap();
        harness
            .grant_app_role(&owner_token, &organization_id, &member, &role_id)
            .await;
        harness.tenant.grant(FakeTenantGrant::new(
            "vault",
            &vault,
            FakeTenantSubject::User(member.clone()),
            [&gone],
        ));
        let on_vault = |token: String| {
            let harness = &harness;
            let body =
                json!({ "permissions": [gone], "resource": { "type": "vault", "id": vault } });
            let gone = gone.clone();
            async move {
                let reply = harness
                    .call(&token, Method::POST, "/api/check", Some(body))
                    .await;
                assert_eq!(reply.status, StatusCode::OK);
                reply.body["results"][gone.as_str()] == json!(true)
            }
        };
        assert!(
            harness
                .permitted(&harness.mint(&member, None).await, &gone)
                .await
        );
        assert!(on_vault(harness.mint(&member, None).await).await);

        harness.tenant.deregister_permission(&gone);

        let member_token = harness.mint(&member, Some(&organization_id)).await;
        assert!(!harness.permitted(&member_token, &gone).await);
        assert!(
            !harness
                .permitted(&harness.mint(&member, None).await, &gone)
                .await
        );
        assert!(!on_vault(harness.mint(&member, None).await).await);
        assert!(
            harness.permitted(&member_token, &kept).await,
            "the role's live key lapsed"
        );
        let held = harness
            .call(
                &owner_token,
                Method::GET,
                &format!("/api/organizations/{organization_id}/members/{member}/roles"),
                None,
            )
            .await;
        let held: Vec<Value> = held
            .body
            .as_array()
            .unwrap()
            .iter()
            .map(|role| json!({ "id": role["id"], "permissions": role["permissions"] }))
            .collect();
        assert_eq!(held, [json!({ "id": role_id, "permissions": [kept] })]);
        let error = harness
            .tenant
            .define_organization_role(FakeTenantOrganizationRole::new(
                format!("relock-{}", new_id()),
                [&kept, &gone],
            ))
            .unwrap_err();
        assert!(error.to_string().contains(&gone), "{error}");
    });
}

#[test]
fn ends_a_memberships_application_roles_when_remove_member_ends_it() {
    block_on(async {
        let harness = accounts();
        let permission = format!("boards:pin-{}", new_id());
        let role_id = harness
            .tenant
            .define_organization_role(FakeTenantOrganizationRole::new(
                format!("pinner-{}", new_id()),
                [&permission],
            ))
            .unwrap();
        let owner = harness.person();
        let member = harness.person();
        let owner_token = harness.mint(&owner, None).await;
        let organization_id = harness.create_organization(&owner_token, "Pinned").await;
        harness
            .tenant
            .add_member(&organization_id, &member, FakeTenantMembership::new())
            .unwrap();
        harness
            .grant_app_role(&owner_token, &organization_id, &member, &role_id)
            .await;
        harness.tenant.remove_member(&organization_id, &member);
        harness
            .tenant
            .add_member(&organization_id, &member, FakeTenantMembership::new())
            .unwrap();
        assert!(
            !harness
                .permitted(
                    &harness.mint(&member, Some(&organization_id)).await,
                    &permission
                )
                .await,
            "a role outlived the membership remove_member ended"
        );
        let held = harness
            .call(
                &owner_token,
                Method::GET,
                &format!("/api/organizations/{organization_id}/members/{member}/roles"),
                None,
            )
            .await;
        assert_eq!(held.body, json!([]));
    });
}

#[test]
fn ends_a_memberships_seeded_permissions_when_a_manager_revokes_the_last_of_it() {
    block_on(async {
        let harness = accounts();
        let permission = format!("rotas:edit-{}", new_id());
        let owner = harness.person();
        let member = harness.person();
        let owner_token = harness.mint(&owner, None).await;
        let organization_id = harness.create_organization(&owner_token, "Rota").await;
        harness
            .tenant
            .add_member(
                &organization_id,
                &member,
                FakeTenantMembership::new().with_permissions([&permission]),
            )
            .unwrap();
        assert!(
            harness
                .permitted(
                    &harness.mint(&member, Some(&organization_id)).await,
                    &permission
                )
                .await
        );
        let revoked = harness
            .call(
                &owner_token,
                Method::DELETE,
                &format!("/api/organizations/{organization_id}/members/{member}/member"),
                None,
            )
            .await;
        assert_eq!(revoked.status, StatusCode::NO_CONTENT);
        let offered = harness
            .call(
                &owner_token,
                Method::POST,
                &format!("/api/organizations/{organization_id}/invitations"),
                Some(json!({ "email": format!("{member}@example.com"), "role": "member" })),
            )
            .await;
        assert_eq!(offered.status, StatusCode::CREATED);
        let member_token = harness.mint(&member, None).await;
        let offer_id = offered.body["membership"]["id"].as_str().unwrap();
        let accepted = harness
            .call(
                &member_token,
                Method::POST,
                &format!("/api/organizations/offers/{offer_id}/accept"),
                None,
            )
            .await;
        assert_eq!(accepted.body["status"], json!("accepted"));
        assert!(
            !harness
                .permitted(
                    &harness.mint(&member, Some(&organization_id)).await,
                    &permission
                )
                .await,
            "rejoining restored what the ended membership was seeded with"
        );
    });
}

#[test]
fn forgets_an_organizations_application_roles_when_it_is_deleted() {
    block_on(async {
        let harness = accounts();
        let permission = format!("archives:seal-{}", new_id());
        let role_id = harness
            .tenant
            .define_organization_role(FakeTenantOrganizationRole::new(
                format!("sealer-{}", new_id()),
                [&permission],
            ))
            .unwrap();
        let owner = harness.person();
        let owner_token = harness.mint(&owner, None).await;
        let organization_id = harness.create_organization(&owner_token, "Sealed").await;
        harness
            .grant_app_role(&owner_token, &organization_id, &owner, &role_id)
            .await;
        let deleted = harness
            .call(
                &owner_token,
                Method::DELETE,
                &format!("/api/organizations/{organization_id}"),
                None,
            )
            .await;
        assert_eq!(deleted.status, StatusCode::NO_CONTENT);
        harness
            .tenant
            .add_organization(FakeTenantOrganization::new(
                &organization_id,
                format!("sealed-{owner}"),
            ))
            .unwrap();
        harness
            .tenant
            .add_member(&organization_id, &owner, FakeTenantMembership::new())
            .unwrap();
        assert!(
            !harness
                .permitted(
                    &harness.mint(&owner, Some(&organization_id)).await,
                    &permission
                )
                .await,
            "a deleted organization's role came back with an organization of its id"
        );
    });
}

#[test]
fn concurrent_exchanges_keep_each_browsers_session_binding() {
    block_on(async {
        let harness = Harness::on("https://identity.example.com");
        harness
            .tenant
            .add_user(FakeTenantUser::new("person", "person"))
            .unwrap();
        harness
            .tenant
            .add_organization(FakeTenantOrganization::new("org", "org"))
            .unwrap();
        harness
            .tenant
            .add_member("org", "person", FakeTenantMembership::new())
            .unwrap();
        let mut codes = Vec::new();
        for device in ["phone", "laptop"] {
            harness.tenant.sign_in_as(
                Some("person"),
                FakeTenantSignIn::new()
                    .in_organization("org")
                    .with_user_agent(device),
            );
            let (reply, verifier) = harness
                .authorize_at(APP.0, None, &[("state", device)])
                .await;
            let location = reply.headers.get(LOCATION).unwrap().to_str().unwrap();
            codes.push((query_value(location, "code").unwrap(), verifier));
        }
        let exchange = |(code, verifier): (String, String)| {
            let harness = &harness;
            async move {
                let reply = harness
                    .form(
                        "/api/oauth2/token",
                        Some(APP),
                        &[
                            ("grant_type", "authorization_code"),
                            ("code", &code),
                            ("redirect_uri", REDIRECT),
                            ("code_verifier", &verifier),
                        ],
                    )
                    .await;
                assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
                reply.body["access_token"].as_str().unwrap().to_owned()
            }
        };
        let mut codes = codes.into_iter();
        let (phone, laptop) = futures_util::future::join(
            exchange(codes.next().unwrap()),
            exchange(codes.next().unwrap()),
        )
        .await;
        for token in [&phone, &laptop] {
            assert_eq!(harness.introspect(token).await["active"], json!(true));
        }
        let current = |sessions: Vec<Value>| {
            let current: Vec<Value> = sessions
                .into_iter()
                .filter(|session| session["current"] == json!(true))
                .collect();
            assert_eq!(current.len(), 1);
            current.into_iter().next().unwrap()
        };
        let phone_session = current(harness.sessions_of(&phone).await);
        let laptop_session = current(harness.sessions_of(&laptop).await);
        assert_eq!(phone_session["userAgent"], json!("phone"));
        assert_eq!(laptop_session["userAgent"], json!("laptop"));
        assert_ne!(phone_session["id"], laptop_session["id"]);
        let revoked = harness
            .call(
                &laptop,
                Method::DELETE,
                &format!(
                    "/api/account/sessions/{}",
                    phone_session["id"].as_str().unwrap()
                ),
                None,
            )
            .await;
        assert_eq!(revoked.status, StatusCode::NO_CONTENT);
        assert_eq!(harness.introspect(&phone).await["active"], json!(false));
        assert_eq!(harness.introspect(&laptop).await["active"], json!(true));
    });
}
