//! The Udibo Identity tenant contract: what an app can ask a tenant over
//! HTTP and what it answers. Run it against
//! [`FakeTenant`](crate::tenant::FakeTenant) to check the fake, or against a
//! real tenant to check that the fake still matches it.
//!
//! The fixture reaches the tenant through an [`HttpClient`] and seeds it
//! through whatever administrative API the tenant has. Each case builds a
//! fixture with [`Fixture::new`], seeds the people, organizations and
//! clients it needs with fresh ids, and runs
//! [`cleanup`](TenantContractFixture::cleanup) whether it passed or failed.
//! A fixture for a real tenant may hand out a handle to one shared tenant
//! from `new`: no case assumes the tenant is empty, and the permissions and
//! resource types the suite seeds are namespaced `contract`.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderMap, Method, StatusCode};
use serde_json::{Value, json};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::services::async_trait;
use udibo_oauth2::transport::{HttpClient, HttpLimits};

use super::Fixture;

/// The tokens a sign-in issued.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantContractTokens {
    /// The access token.
    pub access_token: String,
    /// The refresh token.
    pub refresh_token: String,
}

/// An application's credentials at the token endpoint.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantContractClient {
    /// The client id.
    pub id: String,
    /// The client secret, which a public application is never issued.
    pub secret: Option<String>,
}

/// Who a person added with
/// [`add_user`](TenantContractFixture::add_user) is.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TenantContractProfile {
    /// The address the person holds; when `None` the fixture may give them
    /// any address or none.
    pub email: Option<String>,
    /// Whether that address is verified.
    pub email_verified: bool,
    /// Whether the person has a password. Without one the fixture must still
    /// sign them in, the way a tenant signs such a person in through a linked
    /// account.
    pub password: bool,
}

impl Default for TenantContractProfile {
    fn default() -> Self {
        Self {
            email: None,
            email_verified: true,
            password: true,
        }
    }
}

/// Who a [`TenantContractGrant`] is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TenantContractSubject {
    /// One person.
    User(String),
    /// Every member of an organization.
    Organization(String),
}

/// Permissions on one instance of a resource type.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantContractGrant {
    /// The resource type, registered by the fixture if it is new.
    pub resource_type: String,
    /// The instance's id.
    pub resource_id: String,
    /// Who it is for.
    pub subject: TenantContractSubject,
    /// What they may do on it.
    pub permissions: Vec<String>,
}

/// How [`sign_in`](TenantContractFixture::sign_in) signs a person in.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TenantContractSignInOptions {
    /// Sign in from the browser this person's previous sign-in used, so the
    /// tenant continues that login session. The suite asks for it only
    /// straight after that previous sign-in.
    pub same_browser: bool,
}

impl TenantContractSignInOptions {
    /// A sign-in from a new browser.
    pub fn new_browser() -> Self {
        Self::default()
    }

    /// A sign-in from the previous sign-in's browser.
    pub fn same_browser() -> Self {
        Self { same_browser: true }
    }
}

/// A management permission a tenant administrator assigns a machine
/// application.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TenantContractMachinePermission {
    /// `resource_grants.read`, which `GET /api/resource-grants` requires.
    ResourceGrantsRead,
}

/// What [`add_machine_client`](TenantContractFixture::add_machine_client)
/// registers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TenantContractMachineClientOptions {
    /// The scopes its tokens may carry.
    pub scopes: Vec<String>,
    /// The permissions an administrator assigned it.
    pub permissions: Vec<TenantContractMachinePermission>,
    /// Whether it authenticates with a secret. A public one is issued none,
    /// and the suite expects the token endpoint to refuse it the grant as
    /// `invalid_client`. A tenant that refuses to register a public
    /// application allowed the grant may leave the grant off.
    pub confidential: bool,
}

/// A tenant under test, and how the suite seeds it. Each case builds its
/// own with [`Fixture::new`]; see the [module docs](self) for sharing one
/// real tenant between them.
#[async_trait]
pub trait TenantContractFixture: Fixture {
    /// The tenant's origin; its RFC 8414 metadata is served beneath it.
    fn issuer(&self) -> String;

    /// A confidential first-party client the suite signs in, introspects,
    /// refreshes and revokes with. It must be allowed the `refresh_token`
    /// grant.
    fn client(&self) -> TenantContractClient;

    /// How the suite reaches the tenant.
    fn http(&self) -> Arc<dyn HttpClient>;

    /// Adds a person holding `permissions` tenant-wide and returns their id.
    async fn add_user(&self, permissions: &[&str], profile: TenantContractProfile) -> String;

    /// Links an external sign-in account to a person and returns its id.
    async fn link_account(&self, user_id: &str, provider: &str, email: Option<&str>) -> String;

    /// Adds an organization and returns its id.
    async fn add_organization(&self) -> String;

    /// Makes a person a `member` of an organization, holding `permissions`
    /// inside it.
    async fn add_member(&self, organization_id: &str, user_id: &str, permissions: &[&str]);

    /// Ends a membership.
    async fn remove_member(&self, organization_id: &str, user_id: &str);

    /// Defines a tenant-wide role carrying `permissions`, which an
    /// organization's manager may grant a member through
    /// `POST /api/organizations/{organization}/members/{user}/roles`, and
    /// returns its id.
    async fn add_role(&self, permissions: &[&str]) -> String;

    /// Grants permissions on one resource instance to a person, or to every
    /// member of an organization. Registers the type if it is new.
    async fn grant(&self, grant: TenantContractGrant);

    /// Signs the person in through the authorization code flow and returns
    /// the tokens issued. With an organization named the credential is
    /// issued in it; with none the sign-in picks nothing, leaving the tenant
    /// to decide.
    async fn sign_in(
        &self,
        user_id: &str,
        organization_id: Option<&str>,
        options: TenantContractSignInOptions,
    ) -> TenantContractTokens;

    /// Registers an application allowed the `client_credentials` grant and
    /// no other, and returns its credentials.
    async fn add_machine_client(
        &self,
        options: TenantContractMachineClientOptions,
    ) -> TenantContractClient;

    /// Releases what the case allocated. Runs after every case, passed or
    /// failed. Defaults to doing nothing.
    async fn cleanup(&self) {}
}

/// A tenant that can also deregister a permission key, as an administrator
/// deleting it does: every role keeps carrying the key, but no role confers
/// it or is listed for it any more. Run
/// [`run_tenant_deregister_contract_tests!`](crate::run_tenant_deregister_contract_tests)
/// for the cases that need it.
#[async_trait]
pub trait TenantDeregisterFixture: TenantContractFixture {
    /// Removes `key` from the tenant's registry. The suite deregisters only
    /// keys it named for this purpose.
    async fn deregister_permission(&self, key: &str);
}

#[doc(hidden)]
#[macro_export]
macro_rules! __tenant_contract_suite {
    ($module:ident, ($fixture:ty), [$($case:ident),* $(,)?]) => {
        mod $module {
            #[allow(unused_imports, reason = "the fixture is named from the caller's scope")]
            use super::*;
            $(
                #[test]
                fn $case() {
                    $crate::contract::block_on($crate::contract::tenant::run_case(
                        |fixture: &$fixture| ::std::boxed::Box::pin($crate::contract::tenant::$case(fixture)),
                    ));
                }
            )*
        }
    };
    ($module:ident, ($fixture:ty, $attribute:meta), [$($case:ident),* $(,)?]) => {
        mod $module {
            #[allow(unused_imports, reason = "the fixture is named from the caller's scope")]
            use super::*;
            $(
                #[$attribute]
                async fn $case() {
                    $crate::contract::tenant::run_case(
                        |fixture: &$fixture| ::std::boxed::Box::pin($crate::contract::tenant::$case(fixture)),
                    )
                    .await;
                }
            )*
        }
    };
}

/// Expands to one test per tenant contract case, in a module named
/// `tenant_contract`, each against a fresh fixture from `$fixture`, a
/// [`TenantContractFixture`]. A second argument, such as `tokio::test`,
/// makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_tenant_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__tenant_contract_suite!(
            tenant_contract,
            ($fixture $(, $attribute)?),
            [
                introspection_reports_tenant_wide_permissions_without_organization,
                introspection_picks_a_persons_only_organization,
                introspection_adds_the_picked_organization_and_no_other,
                introspection_keeps_a_refreshed_credential_in_its_organization,
                introspection_stops_answering_once_the_membership_ends,
                memberships_lists_the_callers_organizations_and_no_others,
                memberships_refuses_a_caller_with_no_bearer_token,
                check_answers_the_credentials_own_organization,
                check_answers_tenant_scope_for_a_credential_with_no_organization,
                check_answers_another_organization_the_caller_belongs_to,
                check_answers_an_unjoined_organization_from_tenant_wide_permissions,
                check_answers_an_unknown_organization_as_not_found,
                check_answers_a_resource_from_person_and_organization_grants,
                check_leaves_organization_permissions_out_of_a_resource_answer,
                check_refuses_an_unregistered_resource_type,
                check_refuses_a_caller_with_no_bearer_token,
                check_batch_answers_each_candidate_as_check_would,
                check_batch_refuses_more_than_a_hundred_candidates,
                organizations_creates_one_its_creator_owns,
                organizations_refuses_a_taken_slug,
                organizations_refuses_a_malformed_slug,
                organizations_lets_any_member_read_it_uncached,
                organizations_answers_strangers_and_unknown_ids_alike,
                organizations_lets_a_manager_rename_it_and_no_one_else,
                organizations_lists_member_roles_to_a_manager_only,
                organizations_offers_an_existing_person_a_pending_membership,
                organizations_answers_an_offer_for_someone_else_as_invalid,
                organizations_refuses_a_second_offer_of_a_role,
                organizations_keeps_the_owner_tier_to_owners,
                organizations_refuses_a_plain_member_every_manager_action,
                organizations_keeps_a_managers_actions_to_the_named_organization,
                organizations_refuses_an_invitation_from_a_plain_member,
                organizations_refuses_an_undefined_role,
                organizations_refuses_an_unregistered_return_to,
                organizations_invites_an_address_with_no_account,
                organizations_hides_an_invitation_from_an_unverified_holder,
                organizations_converts_an_invitation_only_for_its_address,
                organizations_withdraws_an_invitation,
                organizations_ends_access_when_a_tier_is_revoked,
                organizations_never_loses_its_last_owner,
                organizations_deletes_for_its_owner_alone_and_not_while_holding_a_grant,
                organizations_refuses_a_caller_with_no_bearer_token,
                member_roles_lists_every_role_when_no_key_is_named,
                member_roles_offers_only_roles_conferring_a_named_key,
                member_roles_matches_nothing_for_an_unknown_or_comma_joined_key,
                member_roles_refuses_an_empty_key,
                member_roles_refuses_more_keys_than_a_tenant_may_register,
                member_roles_refuses_a_plain_member_before_reading_keys,
                app_roles_are_listed_by_the_id_a_grant_takes,
                app_roles_count_inside_the_organization_only,
                app_roles_revoke_ends_the_permission,
                app_roles_refuse_callers_below_the_manager_tier,
                app_roles_answer_anyone_not_an_accepted_member_alike,
                app_roles_refuse_an_unknown_or_unnamed_role,
                app_roles_refuse_revoking_a_built_in_tier_here,
                app_roles_end_with_the_last_membership,
                app_roles_keep_revokes_to_the_named_person_and_organization,
                app_roles_withdraw_only_the_offer_named,
                app_roles_end_nothing_while_another_tier_is_held,
                account_answers_an_empty_bucket_uncached,
                account_merges_a_patch_shallowly,
                account_measures_the_limit_in_utf8_bytes,
                account_refuses_anything_but_a_metadata_object,
                account_keeps_the_bucket_to_eight_levels,
                account_keeps_the_merged_bucket_to_sixteen_kilobytes,
                account_refuses_a_caller_with_no_bearer_token,
                sessions_lists_every_sign_in_the_credentials_own_first,
                sessions_keeps_an_earlier_sign_in_live_across_browsers,
                sessions_keeps_a_refreshed_credential_on_its_session,
                sessions_refuses_to_end_the_callers_own,
                sessions_ends_another_session_and_its_tokens,
                sessions_answers_anothers_or_unknown_sessions_as_not_found,
                sessions_ends_every_other_session,
                sessions_ends_with_a_revoked_token,
                sessions_revokes_the_earlier_credential_of_the_same_browser,
                sessions_refuses_a_body_that_names_anything,
                linked_accounts_lists_them_and_the_password,
                linked_accounts_disconnects_one_while_a_password_remains,
                linked_accounts_refuses_to_disconnect_the_last_way_in,
                linked_accounts_answers_anothers_or_unknown_ids_as_not_found,
                machine_tokens_name_no_person_or_organization,
                machine_tokens_are_inactive_to_another_application,
                machine_tokens_refuse_a_public_application,
                machine_tokens_refuse_unregistered_clients_and_scopes,
                machine_tokens_refuse_an_organization_id,
                machine_tokens_are_refused_where_a_person_is_answered_for,
                resource_grants_lists_who_holds_a_grant,
                resource_grants_lists_in_role_name_order,
                resource_grants_hides_the_listing_from_other_callers,
                resource_grants_refuses_an_unregistered_type_or_missing_id,
                resource_grants_bounds_the_type_and_id,
            ]
        );
    };
}

/// Expands to one test per tenant contract case that deregisters a
/// permission key, in a module named `tenant_deregister_contract`, each
/// against a fresh fixture from `$fixture`, a [`TenantDeregisterFixture`].
/// Run [`run_tenant_contract_tests!`](crate::run_tenant_contract_tests) as
/// well for the whole contract. A second argument, such as `tokio::test`,
/// makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_tenant_deregister_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__tenant_contract_suite!(
            tenant_deregister_contract,
            ($fixture $(, $attribute)?),
            [member_roles_stops_matching_a_deregistered_key]
        );
    };
}

type CaseFuture<'a> = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + 'a>>;

/// Builds a fixture, runs `case` against it, runs
/// [`cleanup`](TenantContractFixture::cleanup) whatever happened, then
/// passes the case's panic on.
#[doc(hidden)]
pub async fn run_case<F: TenantContractFixture>(
    case: impl for<'a> FnOnce(&'a F) -> CaseFuture<'a>,
) {
    use futures_util::FutureExt as _;
    let fixture = F::new().await;
    let outcome = std::panic::AssertUnwindSafe(case(&fixture))
        .catch_unwind()
        .await;
    fixture.cleanup().await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// A reply from the tenant.
struct Reply {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

/// The suite's view of the tenant: the fixture plus the endpoints it
/// advertises.
struct Tenant<'a, F: TenantContractFixture> {
    fixture: &'a F,
    http: Arc<dyn HttpClient>,
    issuer: String,
    metadata: Value,
}

impl<'a, F: TenantContractFixture> Tenant<'a, F> {
    async fn new(fixture: &'a F) -> Self {
        let http = fixture.http();
        let issuer = fixture.issuer();
        let mut tenant = Self {
            fixture,
            http,
            issuer,
            metadata: Value::Null,
        };
        let reply = tenant
            .send(
                Method::GET,
                "/.well-known/oauth-authorization-server",
                None,
                None,
                None,
            )
            .await;
        assert_eq!(
            reply.status,
            StatusCode::OK,
            "the tenant serves its metadata"
        );
        tenant.metadata = reply.body;
        tenant
    }

    fn url(&self, path: &str) -> String {
        if path.starts_with("http://") || path.starts_with("https://") {
            path.to_owned()
        } else {
            format!("{}{path}", self.issuer.trim_end_matches('/'))
        }
    }

    fn endpoint(&self, name: &str) -> String {
        self.metadata[name]
            .as_str()
            .unwrap_or_else(|| panic!("the tenant's metadata names its {name}"))
            .to_owned()
    }

    fn client_auth(&self) -> String {
        let client = self.fixture.client();
        encode_basic_auth(&client.id, client.secret.as_deref().unwrap_or_default())
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        authorization: Option<&str>,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
    ) -> Reply {
        let mut request = http::Request::builder().method(method).uri(self.url(path));
        if let Some(authorization) = authorization {
            request = request.header(AUTHORIZATION, authorization);
        }
        if let Some(content_type) = content_type {
            request = request.header(CONTENT_TYPE, content_type);
        }
        let request = request.body(Bytes::from(body.unwrap_or_default())).unwrap();
        let response = self
            .http
            .send(request, HttpLimits::new(Duration::from_secs(30), 4 << 20))
            .await
            .unwrap_or_else(|error| panic!("the tenant is reachable: {error}"));
        let status = response.status();
        let headers = response.headers().clone();
        let body = if response.body().is_empty() {
            Value::Null
        } else {
            serde_json::from_slice(response.body()).unwrap_or(Value::Null)
        };
        Reply {
            status,
            headers,
            body,
        }
    }

    async fn form(
        &self,
        path: &str,
        authorization: Option<&str>,
        fields: &[(&str, &str)],
    ) -> Reply {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(fields)
            .finish();
        self.send(
            Method::POST,
            path,
            authorization,
            Some("application/x-www-form-urlencoded"),
            Some(body.into_bytes()),
        )
        .await
    }

    /// Calls the tenant's API as `access_token`, sending `body` as JSON.
    async fn call(
        &self,
        access_token: Option<&str>,
        method: Method,
        path: &str,
        body: Option<Value>,
    ) -> Reply {
        let authorization = access_token.map(|token| format!("Bearer {token}"));
        let content_type = body.as_ref().map(|_| "application/json");
        self.send(
            method,
            path,
            authorization.as_deref(),
            content_type,
            body.map(|body| body.to_string().into_bytes()),
        )
        .await
    }

    async fn ask(&self, access_token: &str, path: &str, body: Value) -> Reply {
        self.call(Some(access_token), Method::POST, path, Some(body))
            .await
    }

    async fn introspect(&self, access_token: &str) -> Value {
        let endpoint = self.endpoint("introspection_endpoint");
        let reply = self
            .form(
                &endpoint,
                Some(&self.client_auth()),
                &[("token", access_token)],
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.body
    }

    async fn refresh(&self, refresh_token: &str) -> Reply {
        let endpoint = self.endpoint("token_endpoint");
        self.form(
            &endpoint,
            Some(&self.client_auth()),
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ],
        )
        .await
    }

    async fn sign_in(&self, user_id: &str, organization_id: Option<&str>) -> TenantContractTokens {
        self.fixture
            .sign_in(
                user_id,
                organization_id,
                TenantContractSignInOptions::new_browser(),
            )
            .await
    }

    async fn user(&self, permissions: &[&str]) -> String {
        self.fixture
            .add_user(permissions, TenantContractProfile::default())
            .await
    }
}

/// The people and organizations most cases share, seeded fresh.
struct World {
    member: String,
    outsider: String,
    leaver: String,
    solo: String,
    home: String,
    other: String,
    unjoined: String,
}

async fn seed<F: TenantContractFixture>(tenant: &Tenant<'_, F>) -> World {
    let fixture = tenant.fixture;
    let world = World {
        member: tenant.user(&["contract:tenant"]).await,
        outsider: tenant.user(&[]).await,
        leaver: tenant.user(&[]).await,
        solo: tenant.user(&[]).await,
        home: fixture.add_organization().await,
        other: fixture.add_organization().await,
        unjoined: fixture.add_organization().await,
    };
    fixture
        .add_member(&world.home, &world.member, &["contract:home"])
        .await;
    fixture
        .add_member(&world.other, &world.member, &["contract:other"])
        .await;
    fixture.add_member(&world.home, &world.outsider, &[]).await;
    fixture
        .add_member(&world.home, &world.leaver, &["contract:home"])
        .await;
    fixture
        .add_member(&world.other, &world.solo, &["contract:other"])
        .await;
    fixture
        .grant(TenantContractGrant {
            resource_type: "contract_document".to_owned(),
            resource_id: "direct".to_owned(),
            subject: TenantContractSubject::User(world.outsider.clone()),
            permissions: vec!["contract:read".to_owned()],
        })
        .await;
    fixture
        .grant(TenantContractGrant {
            resource_type: "contract_document".to_owned(),
            resource_id: "shared".to_owned(),
            subject: TenantContractSubject::Organization(world.home.clone()),
            permissions: vec!["contract:write".to_owned()],
        })
        .await;
    world
}

fn sorted(value: &Value) -> Vec<String> {
    let mut values: Vec<String> = value
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    values.sort();
    values
}

fn is_falsy(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(text) => text.is_empty(),
        Value::Bool(flag) => !flag,
        _ => false,
    }
}

/// `bytes` random bytes as lowercase hex.
fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0_u8; bytes];
    udibo_oauth2::crypto::fill_random(&mut buffer);
    buffer.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn random_id() -> String {
    random_hex(16)
}

fn new_email() -> String {
    format!("contract-{}@example.com", random_hex(16))
}

fn new_slug() -> String {
    format!("contract-{}-{}", random_hex(4), random_hex(2))
}

// introspection

/// Introspection reports tenant-wide permissions and no organization for a
/// sign-in that picked none.
pub async fn introspection_reports_tenant_wide_permissions_without_organization<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, None).await;
    let claims = tenant.introspect(&tokens.access_token).await;
    assert_eq!(claims["active"], json!(true));
    assert_eq!(claims["sub"], json!(world.member));
    assert_eq!(sorted(&claims["permissions"]), ["contract:tenant"]);
    assert!(
        is_falsy(&claims["org_id"]),
        "a sign-in with no organization names none"
    );
}

/// Introspection picks a person's only organization when the sign-in names
/// none.
pub async fn introspection_picks_a_persons_only_organization<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.solo, None).await;
    let claims = tenant.introspect(&tokens.access_token).await;
    assert_eq!(claims["org_id"], json!(world.other));
    assert_eq!(sorted(&claims["permissions"]), ["contract:other"]);
}

/// Introspection adds the picked organization and its permissions, and no
/// other's.
pub async fn introspection_adds_the_picked_organization_and_no_other<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, Some(&world.home)).await;
    let claims = tenant.introspect(&tokens.access_token).await;
    assert_eq!(claims["org_id"], json!(world.home));
    assert_eq!(
        sorted(&claims["permissions"]),
        ["contract:home", "contract:tenant"]
    );
}

/// A refreshed credential stays in the organization it was issued for.
pub async fn introspection_keeps_a_refreshed_credential_in_its_organization<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let issued = tenant.sign_in(&world.member, Some(&world.other)).await;
    tenant.sign_in(&world.member, Some(&world.home)).await;
    let reply = tenant.refresh(&issued.refresh_token).await;
    assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
    let access_token = reply.body["access_token"].as_str().unwrap().to_owned();
    let claims = tenant.introspect(&access_token).await;
    assert_eq!(claims["org_id"], json!(world.other));
}

/// Introspection stops answering for an organization once the membership
/// ends.
pub async fn introspection_stops_answering_once_the_membership_ends<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.leaver, Some(&world.home)).await;
    fixture.remove_member(&world.home, &world.leaver).await;
    let claims = tenant.introspect(&tokens.access_token).await;
    assert!(is_falsy(&claims["org_id"]));
    assert!(sorted(&claims["permissions"]).is_empty());
}

// GET /api/memberships

/// `GET /api/memberships` lists the organizations the caller belongs to,
/// and no others.
pub async fn memberships_lists_the_callers_organizations_and_no_others<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, None).await;
    let reply = tenant
        .call(
            Some(&tokens.access_token),
            Method::GET,
            "/api/memberships",
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    let memberships = reply.body["memberships"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut ids: Vec<String> = memberships
        .iter()
        .filter_map(|membership| membership["org_id"].as_str().map(str::to_owned))
        .collect();
    ids.sort();
    let mut expected = vec![world.home.clone(), world.other.clone()];
    expected.sort();
    assert_eq!(ids, expected);
    for membership in &memberships {
        assert_eq!(membership["roles"], json!(["member"]));
        assert!(
            !is_falsy(&membership["org_slug"]),
            "every membership names its slug"
        );
        assert!(
            !is_falsy(&membership["name"]),
            "every membership names its organization"
        );
    }
    assert_eq!(reply.body["cursor"], Value::Null);
}

/// `GET /api/memberships` refuses a caller with no bearer token.
pub async fn memberships_refuses_a_caller_with_no_bearer_token<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let reply = tenant
        .call(None, Method::GET, "/api/memberships", None)
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

// POST /api/check

/// `/api/check` answers the credential's own organization when no resource
/// is named.
pub async fn check_answers_the_credentials_own_organization<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, Some(&world.home)).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({ "permissions": ["contract:home", "contract:other", "contract:tenant"] }),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body,
        json!({
            "subject": world.member,
            "resource": { "type": "organization", "id": world.home },
            "results": { "contract:home": true, "contract:other": false, "contract:tenant": true },
        })
    );
}

/// `/api/check` answers tenant scope alone, naming no resource, for a
/// credential with no organization.
pub async fn check_answers_tenant_scope_for_a_credential_with_no_organization<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, None).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({ "permissions": ["contract:home", "contract:tenant"] }),
        )
        .await;
    assert_eq!(
        answer.body,
        json!({
            "subject": world.member,
            "resource": null,
            "results": { "contract:home": false, "contract:tenant": true },
        })
    );
}

/// `/api/check` answers another organization the caller belongs to when it
/// is named.
pub async fn check_answers_another_organization_the_caller_belongs_to<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, Some(&world.home)).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({
                "permissions": ["contract:other"],
                "resource": { "type": "organization", "id": world.other },
            }),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(answer.body["results"], json!({ "contract:other": true }));
}

/// `/api/check` answers an organization the caller does not belong to from
/// tenant-wide permissions alone.
pub async fn check_answers_an_unjoined_organization_from_tenant_wide_permissions<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, None).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({
                "permissions": ["contract:other", "contract:tenant"],
                "resource": { "type": "organization", "id": world.unjoined },
            }),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body["results"],
        json!({ "contract:other": false, "contract:tenant": true })
    );
}

/// `/api/check` answers an organization that does not exist as not found.
pub async fn check_answers_an_unknown_organization_as_not_found<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, None).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({
                "permissions": ["contract:tenant"],
                "resource": { "type": "organization", "id": random_id() },
            }),
        )
        .await;
    assert_eq!(answer.status, StatusCode::NOT_FOUND);
}

/// `/api/check` answers a resource from a grant to the person and from one
/// to their organization.
pub async fn check_answers_a_resource_from_person_and_organization_grants<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.outsider, None).await;
    let direct = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({
                "permissions": ["contract:read", "contract:write"],
                "resource": { "type": "contract_document", "id": "direct" },
            }),
        )
        .await;
    assert_eq!(direct.status, StatusCode::OK);
    assert_eq!(
        direct.body["results"],
        json!({ "contract:read": true, "contract:write": false })
    );
    let shared = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({
                "permissions": ["contract:write"],
                "resource": { "type": "contract_document", "id": "shared" },
            }),
        )
        .await;
    assert_eq!(shared.body["results"], json!({ "contract:write": true }));
}

/// `/api/check` leaves organization permissions out of a resource answer.
pub async fn check_leaves_organization_permissions_out_of_a_resource_answer<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, Some(&world.home)).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({
                "permissions": ["contract:home", "contract:tenant"],
                "resource": { "type": "contract_document", "id": "direct" },
            }),
        )
        .await;
    assert_eq!(
        answer.body["results"],
        json!({ "contract:home": false, "contract:tenant": true })
    );
}

/// `/api/check` refuses a resource type the tenant has not registered.
pub async fn check_refuses_an_unregistered_resource_type<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.member, None).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check",
            json!({
                "permissions": ["contract:read"],
                "resource": { "type": "contract_unregistered", "id": "x" },
            }),
        )
        .await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST);
}

/// `/api/check` refuses a caller with no bearer token.
pub async fn check_refuses_a_caller_with_no_bearer_token<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let reply = tenant
        .call(
            None,
            Method::POST,
            "/api/check",
            Some(json!({ "permissions": ["contract:tenant"] })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

// POST /api/check/batch

/// `/api/check/batch` answers each candidate id as `/api/check` would.
pub async fn check_batch_answers_each_candidate_as_check_would<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.outsider, None).await;
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check/batch",
            json!({
                "permissions": ["contract:read"],
                "resource": { "type": "contract_document", "ids": ["direct", "unseen"] },
            }),
        )
        .await;
    assert_eq!(answer.status, StatusCode::OK);
    assert_eq!(
        answer.body,
        json!({
            "subject": world.outsider,
            "resource": { "type": "contract_document" },
            "results": {
                "direct": { "contract:read": true },
                "unseen": { "contract:read": false },
            },
        })
    );
}

/// `/api/check/batch` refuses more than a hundred candidates.
pub async fn check_batch_refuses_more_than_a_hundred_candidates<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let world = seed(&tenant).await;
    let tokens = tenant.sign_in(&world.outsider, None).await;
    let ids: Vec<String> = (0..101).map(|index| format!("id-{index}")).collect();
    let answer = tenant
        .ask(
            &tokens.access_token,
            "/api/check/batch",
            json!({
                "permissions": ["contract:read"],
                "resource": { "type": "contract_document", "ids": ids },
            }),
        )
        .await;
    assert_eq!(
        answer.status,
        StatusCode::BAD_REQUEST,
        "answered {}",
        answer.status
    );
}

// the organization API

/// A person with an address, signed in.
struct Person {
    id: String,
    email: String,
    token: String,
}

async fn person<F: TenantContractFixture>(
    tenant: &Tenant<'_, F>,
    profile: TenantContractProfile,
) -> Person {
    let email = profile.email.clone().unwrap_or_else(new_email);
    let id = tenant
        .fixture
        .add_user(
            &[],
            TenantContractProfile {
                email: Some(email.clone()),
                ..profile
            },
        )
        .await;
    let token = tenant.sign_in(&id, None).await.access_token;
    Person { id, email, token }
}

async fn someone<F: TenantContractFixture>(tenant: &Tenant<'_, F>) -> Person {
    person(tenant, TenantContractProfile::default()).await
}

fn str_of(value: &Value, field: &str) -> String {
    value[field].as_str().unwrap_or_default().to_owned()
}

impl<F: TenantContractFixture> Tenant<'_, F> {
    async fn memberships_of(&self, access_token: &str) -> Vec<Value> {
        let reply = self
            .call(Some(access_token), Method::GET, "/api/memberships", None)
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.body["memberships"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    /// Creates an organization as `access_token` and returns it.
    async fn create_organization(&self, access_token: &str) -> Value {
        let slug = new_slug();
        let reply = self
            .call(
                Some(access_token),
                Method::POST,
                "/api/organizations",
                Some(json!({ "name": format!("Contract {slug}"), "slug": slug })),
            )
            .await;
        assert_eq!(reply.status, StatusCode::CREATED, "{}", reply.body);
        reply.body
    }

    async fn invite(
        &self,
        access_token: &str,
        organization_id: &str,
        email: &str,
        role: &str,
    ) -> Reply {
        self.call(
            Some(access_token),
            Method::POST,
            &format!("/api/organizations/{organization_id}/invitations"),
            Some(json!({ "email": email, "role": role })),
        )
        .await
    }

    async fn accept(&self, access_token: &str, offer_id: &str) -> Value {
        let reply = self
            .call(
                Some(access_token),
                Method::POST,
                &format!("/api/organizations/offers/{offer_id}/accept"),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body
    }

    /// Offers `invitee` the `role` in an organization and accepts it.
    async fn seat(&self, manager_token: &str, organization_id: &str, invitee: &Person, role: &str) {
        let offered = self
            .invite(manager_token, organization_id, &invitee.email, role)
            .await;
        assert_eq!(offered.status, StatusCode::CREATED, "{}", offered.body);
        assert_eq!(
            offered.body["status"],
            json!("membership"),
            "{}",
            offered.body
        );
        let accepted = self
            .accept(&invitee.token, &str_of(&offered.body["membership"], "id"))
            .await;
        assert_eq!(accepted["status"], json!("accepted"));
    }

    async fn members_of(&self, access_token: &str, organization_id: &str) -> Reply {
        self.call(
            Some(access_token),
            Method::GET,
            &format!("/api/organizations/{organization_id}/members"),
            None,
        )
        .await
    }

    async fn invitation_ids_of(&self, access_token: &str, organization_id: &str) -> Vec<String> {
        let listed = self
            .call(
                Some(access_token),
                Method::GET,
                &format!("/api/organizations/{organization_id}/invitations"),
                None,
            )
            .await;
        assert_eq!(listed.status, StatusCode::OK);
        ids_of(&listed.body["data"])
    }

    async fn offers_of(&self, access_token: &str) -> Vec<String> {
        let reply = self
            .call(
                Some(access_token),
                Method::GET,
                "/api/organizations/offers",
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        let mut ids = ids_of(&reply.body["offers"]);
        ids.sort();
        ids
    }
}

fn ids_of(list: &Value) -> Vec<String> {
    list.as_array()
        .map(|rows| rows.iter().map(|row| str_of(row, "id")).collect())
        .unwrap_or_default()
}

fn detail(reply: &Reply) -> Value {
    reply.body["detail"].clone()
}

/// An organization with an owner, an admin and a plain member, a stranger,
/// and a rival organization with its own member and an open invitation.
struct Seats {
    owner: Person,
    admin: Person,
    member: Person,
    outsider: Person,
    rival: Person,
    rival_member: Person,
    organization: Value,
    rival_organization: Value,
    rival_invitation_id: String,
}

impl Seats {
    fn id(&self) -> String {
        str_of(&self.organization, "id")
    }

    fn rival_id(&self) -> String {
        str_of(&self.rival_organization, "id")
    }
}

async fn seats<F: TenantContractFixture>(tenant: &Tenant<'_, F>) -> Seats {
    let owner = someone(tenant).await;
    let admin = someone(tenant).await;
    let member = someone(tenant).await;
    let outsider = someone(tenant).await;
    let rival = someone(tenant).await;
    let rival_member = someone(tenant).await;
    let organization = tenant.create_organization(&owner.token).await;
    let id = str_of(&organization, "id");
    tenant.seat(&owner.token, &id, &admin, "admin").await;
    tenant.seat(&owner.token, &id, &member, "member").await;
    let rival_organization = tenant.create_organization(&rival.token).await;
    let rival_id = str_of(&rival_organization, "id");
    tenant
        .seat(&rival.token, &rival_id, &rival_member, "member")
        .await;
    let offer = tenant
        .invite(&rival.token, &rival_id, &new_email(), "member")
        .await;
    assert_eq!(offer.body["status"], json!("invitation"), "{}", offer.body);
    Seats {
        owner,
        admin,
        member,
        outsider,
        rival,
        rival_member,
        organization,
        rival_organization,
        rival_invitation_id: str_of(&offer.body["invitation"], "id"),
    }
}

fn has_no_store(reply: &Reply) -> bool {
    reply
        .headers
        .get(http::header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("no-store"))
}

/// Creating an organization makes its creator its owner.
pub async fn organizations_creates_one_its_creator_owns<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let creator = someone(&tenant).await;
    let slug = new_slug();
    let created = tenant
        .call(
            Some(&creator.token),
            Method::POST,
            "/api/organizations",
            Some(json!({ "name": "Contract Created", "slug": slug })),
        )
        .await;
    assert_eq!(created.status, StatusCode::CREATED);
    assert_eq!(created.body["slug"], json!(slug));
    assert_eq!(created.body["name"], json!("Contract Created"));
    let listed = tenant
        .call(
            Some(&creator.token),
            Method::GET,
            "/api/organizations",
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert_eq!(ids_of(&listed.body["data"]), [str_of(&created.body, "id")]);
    assert_eq!(
        tenant.memberships_of(&creator.token).await,
        [json!({
            "org_id": created.body["id"],
            "org_slug": slug,
            "name": "Contract Created",
            "roles": ["owner"],
        })]
    );
}

/// Creating an organization refuses a slug another organization holds.
pub async fn organizations_refuses_a_taken_slug<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let reply = tenant
        .call(
            Some(&seats.outsider.token),
            Method::POST,
            "/api/organizations",
            Some(json!({ "name": "Contract Taken", "slug": seats.organization["slug"] })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
}

/// Creating an organization refuses a slug that is not lowercase letters,
/// numbers and single hyphens.
pub async fn organizations_refuses_a_malformed_slug<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let outsider = someone(&tenant).await;
    let reply = tenant
        .call(
            Some(&outsider.token),
            Method::POST,
            "/api/organizations",
            Some(json!({ "name": "Contract Shouting", "slug": "Contract--Shouting" })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

/// A member of any tier reads the organization and its members, and no
/// cache keeps them.
pub async fn organizations_lets_any_member_read_it_uncached<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let read = tenant
        .call(
            Some(&seats.member.token),
            Method::GET,
            &format!("/api/organizations/{id}"),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.body["id"], json!(id));
    assert_eq!(read.body["slug"], seats.organization["slug"]);
    assert!(has_no_store(&read));
    let members = tenant.members_of(&seats.member.token, &id).await;
    assert_eq!(members.status, StatusCode::OK);
    assert!(has_no_store(&members));
    let rows = members.body["data"].as_array().cloned().unwrap_or_default();
    let mut seated: Vec<String> = rows
        .iter()
        .map(|row| format!("{}:{}", str_of(row, "userId"), str_of(row, "role")))
        .collect();
    seated.sort();
    let mut expected = vec![
        format!("{}:admin", seats.admin.id),
        format!("{}:member", seats.member.id),
        format!("{}:owner", seats.owner.id),
    ];
    expected.sort();
    assert_eq!(seated, expected);
    assert!(is_falsy(&members.body["hasMore"]));
    for row in &rows {
        assert!(!is_falsy(&row["id"]), "every member row names its grant");
        assert!(!is_falsy(&row["name"]), "every member row names its person");
        assert!(
            !is_falsy(&row["acceptedAt"]),
            "a member row is an accepted grant"
        );
    }
    let member_row = rows
        .iter()
        .find(|row| row["userId"] == json!(seats.member.id));
    assert_eq!(
        member_row.map(|row| row["email"].clone()),
        Some(json!(seats.member.email))
    );
}

/// A non-member, an unknown id and a malformed id get the same 404.
pub async fn organizations_answers_strangers_and_unknown_ids_alike<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let outsider = tenant
        .call(
            Some(&seats.outsider.token),
            Method::GET,
            &format!("/api/organizations/{}", seats.id()),
            None,
        )
        .await;
    let unknown = tenant
        .call(
            Some(&seats.owner.token),
            Method::GET,
            &format!("/api/organizations/{}", random_id()),
            None,
        )
        .await;
    let malformed = tenant
        .call(
            Some(&seats.owner.token),
            Method::GET,
            "/api/organizations/not-an-organization",
            None,
        )
        .await;
    assert_eq!(
        [outsider.status, unknown.status, malformed.status],
        [StatusCode::NOT_FOUND; 3]
    );
    assert_eq!(detail(&outsider), detail(&unknown));
    assert_eq!(detail(&unknown), detail(&malformed));
    let members = tenant.members_of(&seats.outsider.token, &seats.id()).await;
    assert_eq!(members.status, StatusCode::NOT_FOUND);
}

/// An owner or admin renames the organization; a plain member cannot.
pub async fn organizations_lets_a_manager_rename_it_and_no_one_else<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let path = format!("/api/organizations/{}", seats.id());
    let renamed = tenant
        .call(
            Some(&seats.admin.token),
            Method::PATCH,
            &path,
            Some(json!({ "name": "Contract Renamed" })),
        )
        .await;
    assert_eq!(renamed.status, StatusCode::OK);
    assert_eq!(renamed.body["name"], json!("Contract Renamed"));
    assert_eq!(renamed.body["slug"], seats.organization["slug"]);
    for caller in [&seats.member, &seats.outsider] {
        let refused = tenant
            .call(
                Some(&caller.token),
                Method::PATCH,
                &path,
                Some(json!({ "name": "Contract Hijacked" })),
            )
            .await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND);
    }
}

/// The membership tiers an invitation may offer are listed to a manager
/// only.
pub async fn organizations_lists_member_roles_to_a_manager_only<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let path = format!("/api/organizations/{}/member-roles", seats.id());
    let roles = tenant
        .call(Some(&seats.admin.token), Method::GET, &path, None)
        .await;
    assert_eq!(roles.status, StatusCode::OK);
    let listed = roles.body.as_array().cloned().unwrap_or_default();
    assert_eq!(
        listed.iter().take(3).cloned().collect::<Vec<_>>(),
        [
            json!({ "slug": "owner", "name": "Owner" }),
            json!({ "slug": "admin", "name": "Admin" }),
            json!({ "slug": "member", "name": "Member" }),
        ]
    );
    let refused = tenant
        .call(Some(&seats.member.token), Method::GET, &path, None)
        .await;
    assert_eq!(refused.status, StatusCode::NOT_FOUND);
}

/// An existing person is offered a pending membership that confers nothing
/// until they accept it.
pub async fn organizations_offers_an_existing_person_a_pending_membership<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let invitee = someone(&tenant).await;
    let offered = tenant
        .invite(&seats.admin.token, &id, &invitee.email, "member")
        .await;
    assert_eq!(offered.status, StatusCode::CREATED);
    assert_eq!(
        offered.body["status"],
        json!("membership"),
        "{}",
        offered.body
    );
    let membership = &offered.body["membership"];
    assert_eq!(membership["role"], json!("member"));
    assert_eq!(membership["acceptedAt"], Value::Null);
    assert!(tenant.memberships_of(&invitee.token).await.is_empty());
    let before = tenant.members_of(&seats.admin.token, &id).await;
    assert!(
        !before.body["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["userId"] == json!(invitee.id))),
        "a pending grant is not a member"
    );
    let waiting = tenant
        .call(
            Some(&invitee.token),
            Method::GET,
            "/api/organizations/offers",
            None,
        )
        .await;
    assert_eq!(waiting.status, StatusCode::OK);
    let current = tenant
        .call(
            Some(&seats.owner.token),
            Method::GET,
            &format!("/api/organizations/{id}"),
            None,
        )
        .await;
    assert_eq!(
        waiting.body,
        json!({
            "offers": [{
                "id": membership["id"],
                "organizationName": current.body["name"],
                "roleName": "Member",
            }],
            "unverifiedEmail": null,
        })
    );
    let accepted = tenant
        .accept(&invitee.token, &str_of(membership, "id"))
        .await;
    assert_eq!(accepted["status"], json!("accepted"));
    assert_eq!(accepted["membership"]["organizationId"], json!(id));
    assert_eq!(accepted["membership"]["role"], json!("member"));
    let roles: Vec<Value> = tenant
        .memberships_of(&invitee.token)
        .await
        .iter()
        .map(|entry| entry["roles"].clone())
        .collect();
    assert_eq!(roles, [json!(["member"])]);
    let after = tenant.members_of(&seats.admin.token, &id).await;
    assert!(
        after.body["data"]
            .as_array()
            .is_some_and(|rows| rows.iter().any(|row| row["userId"] == json!(invitee.id)))
    );
}

/// An offer the caller cannot accept answers `invalid` and stays unspent.
pub async fn organizations_answers_an_offer_for_someone_else_as_invalid<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let invitee = someone(&tenant).await;
    let offered = tenant
        .invite(&seats.owner.token, &seats.id(), &invitee.email, "member")
        .await;
    assert_eq!(
        offered.body["status"],
        json!("membership"),
        "{}",
        offered.body
    );
    let offer_id = str_of(&offered.body["membership"], "id");
    assert_eq!(
        tenant.accept(&seats.outsider.token, &offer_id).await["status"],
        json!("invalid")
    );
    assert_eq!(
        tenant.accept(&seats.outsider.token, "not-an-offer").await["status"],
        json!("invalid")
    );
    assert_eq!(
        tenant.accept(&invitee.token, &offer_id).await["status"],
        json!("accepted")
    );
}

/// A second offer of a role an address already holds or was offered is
/// refused.
pub async fn organizations_refuses_a_second_offer_of_a_role<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let stranger = new_email();
    let first = tenant
        .invite(&seats.admin.token, &id, &stranger, "member")
        .await;
    assert_eq!(first.status, StatusCode::CREATED);
    let again = tenant
        .invite(&seats.admin.token, &id, &stranger, "member")
        .await;
    assert_eq!(again.status, StatusCode::CONFLICT);
    let held = tenant
        .invite(&seats.admin.token, &id, &seats.member.email, "member")
        .await;
    assert_eq!(held.status, StatusCode::CONFLICT);
}

/// Only owners deal in the owner tier.
pub async fn organizations_keeps_the_owner_tier_to_owners<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let offered = tenant
        .invite(&seats.admin.token, &id, &new_email(), "owner")
        .await;
    assert_eq!(offered.status, StatusCode::FORBIDDEN);
    let revoked = tenant
        .call(
            Some(&seats.admin.token),
            Method::DELETE,
            &format!("/api/organizations/{id}/members/{}/owner", seats.owner.id),
            None,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::FORBIDDEN);
}

/// A plain member gets a stranger's 404 for every manager action, and
/// changes nothing.
pub async fn organizations_refuses_a_plain_member_every_manager_action<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let pending = tenant
        .invite(&seats.admin.token, &id, &new_email(), "member")
        .await;
    assert_eq!(
        pending.body["status"],
        json!("invitation"),
        "{}",
        pending.body
    );
    let pending_id = str_of(&pending.body["invitation"], "id");
    let base = format!("/api/organizations/{id}");
    let actions = [
        (
            Method::DELETE,
            format!("{base}/members/{}/admin", seats.admin.id),
        ),
        (Method::DELETE, format!("{base}/invitations/{pending_id}")),
        (Method::GET, format!("{base}/invitations")),
    ];
    for (method, path) in actions {
        let by_member = tenant
            .call(Some(&seats.member.token), method.clone(), &path, None)
            .await;
        let by_stranger = tenant
            .call(Some(&seats.outsider.token), method.clone(), &path, None)
            .await;
        assert_eq!(
            [by_member.status, by_stranger.status],
            [StatusCode::NOT_FOUND; 2],
            "{method} {path}"
        );
        assert_eq!(detail(&by_member), detail(&by_stranger));
    }
    let members = tenant.members_of(&seats.owner.token, &id).await;
    assert!(
        members.body["data"].as_array().is_some_and(|rows| rows
            .iter()
            .any(|row| row["userId"] == json!(seats.admin.id) && row["role"] == json!("admin"))),
        "a plain member revoked a manager's tier"
    );
    assert!(
        tenant
            .invitation_ids_of(&seats.admin.token, &id)
            .await
            .contains(&pending_id),
        "a plain member withdrew an invitation"
    );
}

/// A manager's actions stay in the organization the path names.
pub async fn organizations_keeps_a_managers_actions_to_the_named_organization<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let base = format!("/api/organizations/{}", seats.id());
    let withdrawn = tenant
        .call(
            Some(&seats.owner.token),
            Method::DELETE,
            &format!("{base}/invitations/{}", seats.rival_invitation_id),
            None,
        )
        .await;
    assert_eq!(withdrawn.status, StatusCode::NOT_FOUND);
    let revoked = tenant
        .call(
            Some(&seats.owner.token),
            Method::DELETE,
            &format!("{base}/members/{}/member", seats.rival_member.id),
            None,
        )
        .await;
    assert_eq!(revoked.status, StatusCode::NOT_FOUND);
    assert!(
        !tenant
            .invitation_ids_of(&seats.owner.token, &seats.id())
            .await
            .contains(&seats.rival_invitation_id),
        "one organization's invitations listed another's"
    );
    let rival_base = format!("/api/organizations/{}", seats.rival_id());
    for (method, path) in [
        (
            Method::DELETE,
            format!("{rival_base}/invitations/{}", seats.rival_invitation_id),
        ),
        (
            Method::DELETE,
            format!("{rival_base}/members/{}/member", seats.rival_member.id),
        ),
        (Method::GET, format!("{rival_base}/invitations")),
    ] {
        let refused = tenant
            .call(Some(&seats.owner.token), method.clone(), &path, None)
            .await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
    assert!(
        tenant
            .invitation_ids_of(&seats.rival.token, &seats.rival_id())
            .await
            .contains(&seats.rival_invitation_id),
        "another organization's manager withdrew this invitation"
    );
    let rival_members = tenant
        .members_of(&seats.rival.token, &seats.rival_id())
        .await;
    assert!(
        rival_members.body["data"]
            .as_array()
            .is_some_and(|rows| rows
                .iter()
                .any(|row| row["userId"] == json!(seats.rival_member.id))),
        "another organization's manager revoked this member"
    );
}

/// An invitation from a plain member is refused as a stranger's is.
pub async fn organizations_refuses_an_invitation_from_a_plain_member<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let offered = tenant
        .invite(&seats.member.token, &seats.id(), &new_email(), "member")
        .await;
    assert_eq!(offered.status, StatusCode::NOT_FOUND);
}

/// An invitation to a role the tenant has not defined is refused.
pub async fn organizations_refuses_an_undefined_role<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let offered = tenant
        .invite(
            &seats.admin.token,
            &seats.id(),
            &new_email(),
            "contract-undefined-role",
        )
        .await;
    assert_eq!(offered.status, StatusCode::BAD_REQUEST);
}

/// An invitation's `return_to` on an origin with no registered redirect URI
/// is refused.
pub async fn organizations_refuses_an_unregistered_return_to<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let reply = tenant
        .call(
            Some(&seats.admin.token),
            Method::POST,
            &format!("/api/organizations/{}/invitations", seats.id()),
            Some(json!({
                "email": new_email(),
                "role": "member",
                "return_to": "https://unregistered.example/welcome",
            })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

/// An address with no account is invited, lowercased, for its verified
/// holder to accept later.
pub async fn organizations_invites_an_address_with_no_account<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let address = new_email();
    let offered = tenant
        .invite(&seats.admin.token, &id, &address.to_uppercase(), "member")
        .await;
    assert_eq!(offered.status, StatusCode::CREATED);
    assert_eq!(
        offered.body["status"],
        json!("invitation"),
        "{}",
        offered.body
    );
    assert_eq!(offered.body["invitation"]["email"], json!(address));
    let invitation_id = str_of(&offered.body["invitation"], "id");
    let listed = tenant
        .call(
            Some(&seats.admin.token),
            Method::GET,
            &format!("/api/organizations/{id}/invitations?status=outstanding"),
            None,
        )
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    assert!(ids_of(&listed.body["data"]).contains(&invitation_id));
    let holder = person(
        &tenant,
        TenantContractProfile {
            email: Some(address),
            ..TenantContractProfile::default()
        },
    )
    .await;
    assert_eq!(
        tenant.offers_of(&holder.token).await,
        std::slice::from_ref(&invitation_id)
    );
    let accepted = tenant.accept(&holder.token, &invitation_id).await;
    assert_eq!(accepted["status"], json!("accepted"));
    assert_eq!(accepted["membership"]["organizationId"], json!(id));
    let joined: Vec<Value> = tenant
        .memberships_of(&holder.token)
        .await
        .iter()
        .map(|entry| entry["org_id"].clone())
        .collect();
    assert_eq!(joined, [json!(id)]);
}

/// An invitation is hidden from its address's unverified holder, who is
/// told the address instead.
pub async fn organizations_hides_an_invitation_from_an_unverified_holder<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let address = new_email();
    let offered = tenant
        .invite(&seats.admin.token, &seats.id(), &address, "member")
        .await;
    assert_eq!(
        offered.body["status"],
        json!("invitation"),
        "{}",
        offered.body
    );
    let holder = person(
        &tenant,
        TenantContractProfile {
            email: Some(address.clone()),
            email_verified: false,
            ..TenantContractProfile::default()
        },
    )
    .await;
    let waiting = tenant
        .call(
            Some(&holder.token),
            Method::GET,
            "/api/organizations/offers",
            None,
        )
        .await;
    assert_eq!(
        waiting.body,
        json!({ "offers": [], "unverifiedEmail": address })
    );
    let invitation_id = str_of(&offered.body["invitation"], "id");
    assert_eq!(
        tenant.accept(&holder.token, &invitation_id).await["status"],
        json!("wrong-account")
    );
}

/// An invitation converts only for the address it names.
pub async fn organizations_converts_an_invitation_only_for_its_address<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let offered = tenant
        .invite(&seats.admin.token, &seats.id(), &new_email(), "member")
        .await;
    assert_eq!(
        offered.body["status"],
        json!("invitation"),
        "{}",
        offered.body
    );
    let other = someone(&tenant).await;
    let invitation_id = str_of(&offered.body["invitation"], "id");
    assert_eq!(
        tenant.accept(&other.token, &invitation_id).await["status"],
        json!("wrong-account")
    );
}

/// A withdrawn invitation can no longer be accepted.
pub async fn organizations_withdraws_an_invitation<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let address = new_email();
    let offered = tenant
        .invite(&seats.admin.token, &id, &address, "member")
        .await;
    assert_eq!(
        offered.body["status"],
        json!("invitation"),
        "{}",
        offered.body
    );
    let invitation_id = str_of(&offered.body["invitation"], "id");
    let withdrawn = tenant
        .call(
            Some(&seats.admin.token),
            Method::DELETE,
            &format!("/api/organizations/{id}/invitations/{invitation_id}"),
            None,
        )
        .await;
    assert_eq!(withdrawn.status, StatusCode::NO_CONTENT);
    assert!(
        !tenant
            .invitation_ids_of(&seats.admin.token, &id)
            .await
            .contains(&invitation_id)
    );
    let holder = person(
        &tenant,
        TenantContractProfile {
            email: Some(address),
            ..TenantContractProfile::default()
        },
    )
    .await;
    assert_eq!(
        tenant.accept(&holder.token, &invitation_id).await["status"],
        json!("invalid")
    );
}

/// A manager revoking a member's tier ends their access.
pub async fn organizations_ends_access_when_a_tier_is_revoked<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let id = seats.id();
    let leaver = someone(&tenant).await;
    tenant
        .seat(&seats.admin.token, &id, &leaver, "member")
        .await;
    let path = format!("/api/organizations/{id}/members/{}/member", leaver.id);
    let revoked = tenant
        .call(Some(&seats.admin.token), Method::DELETE, &path, None)
        .await;
    assert_eq!(revoked.status, StatusCode::NO_CONTENT);
    assert!(tenant.memberships_of(&leaver.token).await.is_empty());
    let read = tenant
        .call(
            Some(&leaver.token),
            Method::GET,
            &format!("/api/organizations/{id}"),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::NOT_FOUND);
    let again = tenant
        .call(Some(&seats.admin.token), Method::DELETE, &path, None)
        .await;
    assert_eq!(again.status, StatusCode::NOT_FOUND);
}

/// An organization is never left without an owner.
pub async fn organizations_never_loses_its_last_owner<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let reply = tenant
        .call(
            Some(&seats.owner.token),
            Method::DELETE,
            &format!(
                "/api/organizations/{}/members/{}/owner",
                seats.id(),
                seats.owner.id
            ),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
}

/// Only an owner deletes an organization, and not while it holds a grant.
pub async fn organizations_deletes_for_its_owner_alone_and_not_while_holding_a_grant<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let doomed = str_of(&tenant.create_organization(&seats.owner.token).await, "id");
    tenant
        .seat(&seats.owner.token, &doomed, &seats.admin, "admin")
        .await;
    tenant
        .seat(&seats.owner.token, &doomed, &seats.member, "member")
        .await;
    let path = format!("/api/organizations/{doomed}");
    let by_admin = tenant
        .call(Some(&seats.admin.token), Method::DELETE, &path, None)
        .await;
    assert_eq!(by_admin.status, StatusCode::FORBIDDEN);
    let by_member = tenant
        .call(Some(&seats.member.token), Method::DELETE, &path, None)
        .await;
    assert_eq!(by_member.status, StatusCode::NOT_FOUND);
    let holding = str_of(&tenant.create_organization(&seats.owner.token).await, "id");
    fixture
        .grant(TenantContractGrant {
            resource_type: "contract_document".to_owned(),
            resource_id: format!("held-{holding}"),
            subject: TenantContractSubject::Organization(holding.clone()),
            permissions: vec!["contract:read".to_owned()],
        })
        .await;
    let blocked = tenant
        .call(
            Some(&seats.owner.token),
            Method::DELETE,
            &format!("/api/organizations/{holding}"),
            None,
        )
        .await;
    assert_eq!(blocked.status, StatusCode::CONFLICT);
    let deleted = tenant
        .call(Some(&seats.owner.token), Method::DELETE, &path, None)
        .await;
    assert_eq!(deleted.status, StatusCode::NO_CONTENT);
    let gone = tenant
        .call(Some(&seats.member.token), Method::GET, &path, None)
        .await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    assert!(
        !tenant
            .memberships_of(&seats.member.token)
            .await
            .iter()
            .any(|entry| entry["org_id"] == json!(doomed))
    );
}

/// The organization API refuses a caller with no bearer token.
pub async fn organizations_refuses_a_caller_with_no_bearer_token<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let reply = tenant
        .call(None, Method::GET, "/api/organizations", None)
        .await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

// member-role narrowing

/// Four roles defined for one case: two products' keys, a role mixing
/// them, and an archive role whose key a deregistration case removes.
struct RoleSet {
    projects_read: String,
    projects_write: String,
    reports_edit: String,
    archive_read: String,
    archive_write: String,
    project_lead: String,
    report_editor: String,
    portal_owner: String,
    archivist: String,
}

impl RoleSet {
    fn all(&self) -> Vec<String> {
        let mut ids = vec![
            self.project_lead.clone(),
            self.report_editor.clone(),
            self.portal_owner.clone(),
            self.archivist.clone(),
        ];
        ids.sort();
        ids
    }
}

async fn role_set<F: TenantContractFixture>(tenant: &Tenant<'_, F>) -> RoleSet {
    let run = random_hex(4);
    let projects_read = format!("contract-projects-{run}:read");
    let projects_write = format!("contract-projects-{run}:write");
    let reports_edit = format!("contract-reports-{run}:edit");
    let archive_read = format!("contract-archive-{run}:read");
    let archive_write = format!("contract-archive-{run}:write");
    let project_lead = tenant
        .fixture
        .add_role(&[&projects_read, &projects_write])
        .await;
    let report_editor = tenant.fixture.add_role(&[&reports_edit]).await;
    let portal_owner = tenant
        .fixture
        .add_role(&[&projects_read, &reports_edit])
        .await;
    let archivist = tenant
        .fixture
        .add_role(&[&archive_read, &archive_write])
        .await;
    RoleSet {
        projects_read,
        projects_write,
        reports_edit,
        archive_read,
        archive_write,
        project_lead,
        report_editor,
        portal_owner,
        archivist,
    }
}

fn naming<S: AsRef<str>>(keys: &[S]) -> String {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for key in keys {
        query.append_pair("permission", key.as_ref());
    }
    format!("?{}", query.finish())
}

fn many_keys(count: usize) -> Vec<String> {
    (0..count).map(|index| format!("k{index}")).collect()
}

const EMPTY_KEY_REFUSAL: &str = "Name a permission key in every permission parameter";
const TOO_MANY_KEYS_REFUSAL: &str =
    "Name at most 500 permission keys, as many as a tenant may register";

impl<F: TenantContractFixture> Tenant<'_, F> {
    async fn member_roles(&self, access_token: &str, organization_id: &str, query: &str) -> Reply {
        self.call(
            Some(access_token),
            Method::GET,
            &format!("/api/organizations/{organization_id}/member-roles{query}"),
            None,
        )
        .await
    }

    /// The ids of `roles` that the member-role list for `query` offers,
    /// sorted, after checking the built-in tiers are listed without ids.
    async fn offered(&self, seats: &Seats, roles: &RoleSet, query: &str) -> Vec<String> {
        let reply = self
            .member_roles(&seats.admin.token, &seats.id(), query)
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{query}: {}", reply.body);
        let entries = reply.body.as_array().cloned().unwrap_or_default();
        for slug in ["owner", "admin", "member"] {
            let tier = entries.iter().find(|entry| entry["slug"] == json!(slug));
            assert!(
                tier.is_some(),
                "the built-in {slug} tier is listed for {query}"
            );
            assert!(
                tier.and_then(|tier| tier.get("id")).is_none(),
                "the built-in {slug} tier has no id"
            );
        }
        let ours = roles.all();
        let mut ids: Vec<String> = entries
            .iter()
            .filter_map(|entry| entry["id"].as_str().map(str::to_owned))
            .filter(|id| ours.contains(id))
            .collect();
        ids.sort();
        ids
    }
}

fn sorted_ids(ids: &[&String]) -> Vec<String> {
    let mut ids: Vec<String> = ids.iter().map(|id| (*id).clone()).collect();
    ids.sort();
    ids
}

fn refusal(reply: &Reply) -> Value {
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    reply
        .body
        .get("fieldErrors")
        .cloned()
        .unwrap_or_else(|| json!({}))
}

/// With no permission key named, the member-role list offers every
/// tenant-wide role.
pub async fn member_roles_lists_every_role_when_no_key_is_named<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let roles = role_set(&tenant).await;
    assert_eq!(tenant.offered(&seats, &roles, "").await, roles.all());
}

/// Naming keys offers only the roles conferring one of them, and a role
/// mixing two products' keys to both.
pub async fn member_roles_offers_only_roles_conferring_a_named_key<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let roles = role_set(&tenant).await;
    assert_eq!(
        tenant
            .offered(
                &seats,
                &roles,
                &naming(&[&roles.projects_read, &roles.projects_write])
            )
            .await,
        sorted_ids(&[&roles.project_lead, &roles.portal_owner])
    );
    assert_eq!(
        tenant
            .offered(&seats, &roles, &naming(&[&roles.projects_write]))
            .await,
        vec![roles.project_lead.clone()]
    );
    assert_eq!(
        tenant
            .offered(&seats, &roles, &naming(&[&roles.reports_edit]))
            .await,
        sorted_ids(&[&roles.report_editor, &roles.portal_owner])
    );
}

/// A key nobody registered, or two keys joined by a comma, matches
/// nothing without refusing the read.
pub async fn member_roles_matches_nothing_for_an_unknown_or_comma_joined_key<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let roles = role_set(&tenant).await;
    let unknown = format!("contract-unknown-{}:read", random_hex(4));
    assert!(
        tenant
            .offered(&seats, &roles, &naming(&[&unknown]))
            .await
            .is_empty()
    );
    let joined = format!("{},{}", roles.projects_read, roles.reports_edit);
    assert!(
        tenant
            .offered(&seats, &roles, &naming(&[&joined]))
            .await
            .is_empty()
    );
}

/// A role stops matching a key the tenant deregistered, while its live
/// keys still match it and the unfiltered list still names it.
pub async fn member_roles_stops_matching_a_deregistered_key<F: TenantDeregisterFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let roles = role_set(&tenant).await;
    assert_eq!(
        tenant
            .offered(&seats, &roles, &naming(&[&roles.archive_read]))
            .await,
        vec![roles.archivist.clone()]
    );
    fixture.deregister_permission(&roles.archive_read).await;
    assert!(
        tenant
            .offered(&seats, &roles, &naming(&[&roles.archive_read]))
            .await
            .is_empty()
    );
    assert_eq!(
        tenant
            .offered(&seats, &roles, &naming(&[&roles.archive_write]))
            .await,
        vec![roles.archivist.clone()]
    );
    assert!(
        tenant
            .offered(&seats, &roles, "")
            .await
            .contains(&roles.archivist),
        "the unfiltered list still names the role"
    );
}

/// An empty key, bare or beside a named one, is refused rather than read
/// as no filter.
pub async fn member_roles_refuses_an_empty_key<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let roles = role_set(&tenant).await;
    let beside = format!("{}&permission=", naming(&[&roles.projects_read]));
    for query in ["?permission=", "?permission", beside.as_str()] {
        let reply = tenant
            .member_roles(&seats.admin.token, &seats.id(), query)
            .await;
        assert_eq!(
            refusal(&reply),
            json!({ "permission": EMPTY_KEY_REFUSAL }),
            "{query}"
        );
    }
}

/// More keys than a tenant may register are refused, before an empty key
/// is looked at, and exactly that many are accepted.
pub async fn member_roles_refuses_more_keys_than_a_tenant_may_register<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let roles = role_set(&tenant).await;
    let keys = many_keys(501);
    let too_many = json!({ "permission": TOO_MANY_KEYS_REFUSAL });
    let reply = tenant
        .member_roles(&seats.admin.token, &seats.id(), &naming(&keys))
        .await;
    assert_eq!(refusal(&reply), too_many);
    let mut with_empty = keys.clone();
    if let Some(first) = with_empty.first_mut() {
        first.clear();
    }
    let reply = tenant
        .member_roles(&seats.admin.token, &seats.id(), &naming(&with_empty))
        .await;
    assert_eq!(
        refusal(&reply),
        too_many,
        "the key count is checked before an empty key"
    );
    assert!(
        tenant
            .offered(&seats, &roles, &naming(&keys[..500]))
            .await
            .is_empty()
    );
}

/// A plain member gets the same 404 whatever keys the query names.
pub async fn member_roles_refuses_a_plain_member_before_reading_keys<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let seats = seats(&tenant).await;
    let roles = role_set(&tenant).await;
    let unfiltered = tenant
        .member_roles(&seats.member.token, &seats.id(), "")
        .await;
    assert_eq!(unfiltered.status, StatusCode::NOT_FOUND);
    for query in [
        naming(&[&roles.projects_read]),
        "?permission=".to_owned(),
        naming(&many_keys(501)),
    ] {
        let refused = tenant
            .member_roles(&seats.member.token, &seats.id(), &query)
            .await;
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{query}");
        assert_eq!(refused.body, unfiltered.body, "{query}");
    }
}

// application roles a manager grants a member

const APP_PERMISSION: &str = "contract:app";

fn random_uuid() -> String {
    let hex = random_hex(16);
    let part = |range: std::ops::Range<usize>| hex.get(range).unwrap_or_default().to_owned();
    format!(
        "{}-{}-4{}-a{}-{}",
        part(0..8),
        part(8..12),
        part(13..16),
        part(17..20),
        part(20..32)
    )
}

/// Seats plus a tenant-wide role conferring [`APP_PERMISSION`], with the
/// entry member-roles lists for it.
struct AppRoles {
    seats: Seats,
    role_id: String,
    option: Value,
}

async fn app_roles<F: TenantContractFixture>(tenant: &Tenant<'_, F>) -> AppRoles {
    let seats = seats(tenant).await;
    let role_id = tenant.fixture.add_role(&[APP_PERMISSION]).await;
    let listed = tenant
        .member_roles(&seats.admin.token, &seats.id(), "")
        .await;
    assert_eq!(listed.status, StatusCode::OK);
    let option = listed.body.as_array().and_then(|entries| {
        entries
            .iter()
            .find(|entry| entry["id"] == json!(role_id))
            .cloned()
    });
    assert!(
        option.is_some(),
        "member-roles does not list the role by its id"
    );
    AppRoles {
        seats,
        role_id,
        option: option.unwrap_or_default(),
    }
}

fn roles_path(user_id: &str, organization_id: &str) -> String {
    format!("/api/organizations/{organization_id}/members/{user_id}/roles")
}

impl AppRoles {
    fn path(&self, user_id: &str) -> String {
        roles_path(user_id, &self.seats.id())
    }
}

impl<F: TenantContractFixture> Tenant<'_, F> {
    async fn seated(&self, app: &AppRoles) -> Person {
        let seated = someone(self).await;
        self.seat(&app.seats.owner.token, &app.seats.id(), &seated, "member")
            .await;
        seated
    }

    async fn grant_role(
        &self,
        manager_token: &str,
        user_id: &str,
        role_id: &str,
        organization_id: &str,
    ) -> Reply {
        self.call(
            Some(manager_token),
            Method::POST,
            &roles_path(user_id, organization_id),
            Some(json!({ "roleId": role_id })),
        )
        .await
    }

    async fn held_by(&self, user_id: &str, manager_token: &str, organization_id: &str) -> Value {
        let reply = self
            .call(
                Some(manager_token),
                Method::GET,
                &roles_path(user_id, organization_id),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body
    }

    async fn holds(&self, access_token: &str, organization_id: Option<&str>) -> bool {
        let mut body = json!({ "permissions": [APP_PERMISSION] });
        if let Some(id) = organization_id {
            body["resource"] = json!({ "type": "organization", "id": id });
        }
        let reply = self.ask(access_token, "/api/check", body).await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["results"][APP_PERMISSION] == json!(true)
    }

    async fn delete(&self, access_token: &str, path: &str) -> StatusCode {
        self.call(Some(access_token), Method::DELETE, path, None)
            .await
            .status
    }
}

fn role_ids(held: &Value) -> Vec<String> {
    ids_of(held)
}

/// member-roles names a tenant-wide role by the id a grant takes, and no
/// built-in tier by any id.
pub async fn app_roles_are_listed_by_the_id_a_grant_takes<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    assert_eq!(app.option["id"], json!(app.role_id));
    assert!(
        !is_falsy(&app.option["slug"]),
        "the role is listed by its slug"
    );
    assert!(
        !is_falsy(&app.option["name"]),
        "the role is listed by its name"
    );
    let listed = tenant
        .member_roles(&app.seats.owner.token, &app.seats.id(), "")
        .await;
    let entries = listed.body.as_array().cloned().unwrap_or_default();
    for slug in ["owner", "admin", "member"] {
        let tier = entries.iter().find(|entry| entry["slug"] == json!(slug));
        assert!(tier.is_some(), "the built-in {slug} tier is listed");
        assert!(
            tier.and_then(|tier| tier.get("id")).is_none(),
            "the built-in {slug} tier has an id"
        );
    }
}

/// A role granted an accepted member counts inside that organization
/// only, and granting it again changes nothing.
pub async fn app_roles_count_inside_the_organization_only<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let member = tenant.seated(&app).await;
    tenant
        .seat(&seats.rival.token, &seats.rival_id(), &member, "member")
        .await;
    assert!(!tenant.holds(&member.token, Some(&seats.id())).await);
    let granted = tenant
        .grant_role(&seats.admin.token, &member.id, &app.role_id, &seats.id())
        .await;
    assert_eq!(granted.status, StatusCode::CREATED, "{}", granted.body);
    assert_eq!(granted.body["subjectId"], json!(member.id));
    assert_eq!(granted.body["roleId"], json!(app.role_id));
    assert_eq!(granted.body["builtInRole"], Value::Null);
    assert_eq!(granted.body["scopeType"], json!("organization"));
    assert_eq!(granted.body["scopeId"], json!(seats.id()));
    assert_eq!(granted.body["created"], json!(true));
    assert!(tenant.holds(&member.token, Some(&seats.id())).await);
    assert!(
        !tenant.holds(&member.token, None).await,
        "a role held in an organization answered at tenant scope"
    );
    assert!(
        !tenant.holds(&member.token, Some(&seats.rival_id())).await,
        "a role held in one organization answered for another it belongs to"
    );
    assert_eq!(
        tenant
            .held_by(&member.id, &seats.admin.token, &seats.id())
            .await,
        json!([{
            "id": app.role_id,
            "builtInRole": null,
            "organizationId": null,
            "slug": app.option["slug"],
            "name": app.option["name"],
            "permissions": [APP_PERMISSION],
        }])
    );
    let again = tenant
        .grant_role(&seats.owner.token, &member.id, &app.role_id, &seats.id())
        .await;
    assert_eq!(again.status, StatusCode::CREATED);
    assert_eq!(again.body["id"], granted.body["id"]);
    assert_eq!(again.body["created"], json!(false));
    assert_eq!(
        role_ids(
            &tenant
                .held_by(&member.id, &seats.admin.token, &seats.id())
                .await
        )
        .len(),
        1
    );
}

/// After a revoke the permission stops answering and the role is not
/// found.
pub async fn app_roles_revoke_ends_the_permission<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let member = tenant.seated(&app).await;
    let granted = tenant
        .grant_role(&seats.admin.token, &member.id, &app.role_id, &seats.id())
        .await;
    assert_eq!(granted.status, StatusCode::CREATED);
    let role_path = format!("{}/{}", app.path(&member.id), app.role_id);
    assert_eq!(
        tenant.delete(&seats.admin.token, &role_path).await,
        StatusCode::NO_CONTENT
    );
    assert!(!tenant.holds(&member.token, Some(&seats.id())).await);
    assert_eq!(
        tenant
            .held_by(&member.id, &seats.admin.token, &seats.id())
            .await,
        json!([])
    );
    assert_eq!(
        tenant.delete(&seats.admin.token, &role_path).await,
        StatusCode::NOT_FOUND
    );
}

/// A plain member and a stranger get, for every verb, the 404 an unknown
/// organization gets, and change nothing.
pub async fn app_roles_refuse_callers_below_the_manager_tier<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let member = tenant.seated(&app).await;
    let granted = tenant
        .grant_role(&seats.admin.token, &member.id, &app.role_id, &seats.id())
        .await;
    assert_eq!(granted.status, StatusCode::CREATED);
    let unknown = random_uuid();
    let grant = Some(json!({ "roleId": app.role_id }));
    let verbs = [
        (Method::GET, String::new(), None),
        (Method::POST, String::new(), grant),
        (Method::DELETE, format!("/{}", app.role_id), None),
    ];
    for (method, suffix, body) in verbs {
        let path =
            |organization_id: &str| format!("{}{suffix}", roles_path(&member.id, organization_id));
        let on_unknown = tenant
            .call(
                Some(&seats.owner.token),
                method.clone(),
                &path(&unknown),
                body.clone(),
            )
            .await;
        assert_eq!(
            on_unknown.status,
            StatusCode::NOT_FOUND,
            "{method} on an unknown id"
        );
        for caller in [&seats.member, &seats.outsider] {
            let refused = tenant
                .call(
                    Some(&caller.token),
                    method.clone(),
                    &path(&seats.id()),
                    body.clone(),
                )
                .await;
            assert_eq!(
                refused.status,
                StatusCode::NOT_FOUND,
                "{method} below the manager tier"
            );
            assert_eq!(detail(&refused), detail(&on_unknown));
        }
    }
    assert!(
        tenant.holds(&member.token, Some(&seats.id())).await,
        "a refused revoke took the role away"
    );
}

/// A pending member, a non-member and an unknown user get one 404, and
/// nothing is granted.
pub async fn app_roles_answer_anyone_not_an_accepted_member_alike<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let pending = someone(&tenant).await;
    let offered = tenant
        .invite(&seats.admin.token, &seats.id(), &pending.email, "member")
        .await;
    assert_eq!(
        offered.body["status"],
        json!("membership"),
        "{}",
        offered.body
    );
    let mut details = Vec::new();
    for user_id in [pending.id.clone(), seats.outsider.id.clone(), random_uuid()] {
        let read = tenant
            .call(
                Some(&seats.admin.token),
                Method::GET,
                &app.path(&user_id),
                None,
            )
            .await;
        let granted = tenant
            .grant_role(&seats.admin.token, &user_id, &app.role_id, &seats.id())
            .await;
        assert_eq!(
            (read.status, granted.status),
            (StatusCode::NOT_FOUND, StatusCode::NOT_FOUND),
            "{user_id}"
        );
        details.push(detail(&read));
        details.push(detail(&granted));
    }
    details.dedup();
    assert_eq!(details.len(), 1, "{details:?}");
    let accepted = tenant
        .accept(&pending.token, &str_of(&offered.body["membership"], "id"))
        .await;
    assert_eq!(accepted["status"], json!("accepted"));
    assert_eq!(
        tenant
            .held_by(&pending.id, &seats.admin.token, &seats.id())
            .await,
        json!([])
    );
    assert!(!tenant.holds(&pending.token, Some(&seats.id())).await);
}

/// A role the tenant does not know is refused with 404, and a grant naming
/// no role with 400.
pub async fn app_roles_refuse_an_unknown_or_unnamed_role<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let member = tenant.seated(&app).await;
    let unknown = tenant
        .grant_role(&seats.admin.token, &member.id, &random_uuid(), &seats.id())
        .await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let unnamed = tenant
        .call(
            Some(&seats.admin.token),
            Method::POST,
            &app.path(&member.id),
            Some(json!({})),
        )
        .await;
    assert_eq!(unnamed.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        tenant
            .held_by(&member.id, &seats.admin.token, &seats.id())
            .await,
        json!([])
    );
}

/// A manager revoking a built-in role they do not hold there is refused
/// with 403, and any other name is answered with 404.
pub async fn app_roles_refuse_revoking_a_built_in_tier_here<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let member = tenant.seated(&app).await;
    let base = app.path(&member.id);
    assert_eq!(
        tenant
            .delete(&seats.admin.token, &format!("{base}/owner"))
            .await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        tenant
            .delete(&seats.owner.token, &format!("{base}/member"))
            .await,
        StatusCode::FORBIDDEN,
        "an owner membership is not a built-in role held there"
    );
    assert_eq!(
        tenant
            .delete(&seats.owner.token, &format!("{base}/not-a-role"))
            .await,
        StatusCode::NOT_FOUND
    );
}

/// A person's last membership ending ends the roles and open offers it
/// carried, so rejoining restores nothing.
pub async fn app_roles_end_with_the_last_membership<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let address = new_email();
    let invited = tenant
        .invite(&seats.owner.token, &seats.id(), &address, "admin")
        .await;
    assert_eq!(
        invited.body["status"],
        json!("invitation"),
        "{}",
        invited.body
    );
    let invitation_id = str_of(&invited.body["invitation"], "id");
    let leaver = person(
        &tenant,
        TenantContractProfile {
            email: Some(address.clone()),
            ..TenantContractProfile::default()
        },
    )
    .await;
    tenant
        .seat(&seats.owner.token, &seats.id(), &leaver, "member")
        .await;
    let owner_offer = tenant
        .invite(&seats.owner.token, &seats.id(), &address, "owner")
        .await;
    assert_eq!(
        owner_offer.body["status"],
        json!("membership"),
        "{}",
        owner_offer.body
    );
    let granted = tenant
        .grant_role(&seats.admin.token, &leaver.id, &app.role_id, &seats.id())
        .await;
    assert_eq!(granted.status, StatusCode::CREATED);
    let mut expected = vec![
        invitation_id.clone(),
        str_of(&owner_offer.body["membership"], "id"),
    ];
    expected.sort();
    assert_eq!(tenant.offers_of(&leaver.token).await, expected);

    let membership = format!(
        "/api/organizations/{}/members/{}/member",
        seats.id(),
        leaver.id
    );
    assert_eq!(
        tenant.delete(&seats.admin.token, &membership).await,
        StatusCode::NO_CONTENT
    );
    assert!(tenant.offers_of(&leaver.token).await.is_empty());
    assert!(
        !tenant
            .invitation_ids_of(&seats.owner.token, &seats.id())
            .await
            .contains(&invitation_id),
        "an invitation to the leaver's address outlived their membership"
    );
    let read = tenant
        .call(
            Some(&seats.admin.token),
            Method::GET,
            &app.path(&leaver.id),
            None,
        )
        .await;
    assert_eq!(read.status, StatusCode::NOT_FOUND);

    tenant
        .seat(&seats.owner.token, &seats.id(), &leaver, "member")
        .await;
    assert_eq!(
        tenant
            .held_by(&leaver.id, &seats.admin.token, &seats.id())
            .await,
        json!([])
    );
    assert!(
        !tenant.holds(&leaver.token, Some(&seats.id())).await,
        "rejoining restored a role the last membership carried"
    );
}

/// A role revoke and a membership's end touch only the person and
/// organization they name.
pub async fn app_roles_keep_revokes_to_the_named_person_and_organization<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let address = new_email();
    let elsewhere = tenant
        .invite(&seats.rival.token, &seats.rival_id(), &address, "member")
        .await;
    assert_eq!(
        elsewhere.body["status"],
        json!("invitation"),
        "{}",
        elsewhere.body
    );
    let leaver = person(
        &tenant,
        TenantContractProfile {
            email: Some(address.clone()),
            ..TenantContractProfile::default()
        },
    )
    .await;
    tenant
        .seat(&seats.owner.token, &seats.id(), &leaver, "member")
        .await;
    let bystander = tenant.seated(&app).await;
    tenant
        .seat(&seats.rival.token, &seats.rival_id(), &bystander, "member")
        .await;
    for user_id in [&leaver.id, &bystander.id] {
        let granted = tenant
            .grant_role(&seats.admin.token, user_id, &app.role_id, &seats.id())
            .await;
        assert_eq!(granted.status, StatusCode::CREATED);
    }
    let granted = tenant
        .grant_role(
            &seats.rival.token,
            &bystander.id,
            &app.role_id,
            &seats.rival_id(),
        )
        .await;
    assert_eq!(granted.status, StatusCode::CREATED);

    let membership = format!(
        "/api/organizations/{}/members/{}/member",
        seats.id(),
        leaver.id
    );
    assert_eq!(
        tenant.delete(&seats.admin.token, &membership).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        role_ids(
            &tenant
                .held_by(&bystander.id, &seats.admin.token, &seats.id())
                .await
        ),
        vec![app.role_id.clone()],
        "one person's membership ending took another's role"
    );
    assert!(
        tenant
            .invitation_ids_of(&seats.rival.token, &seats.rival_id())
            .await
            .contains(&str_of(&elsewhere.body["invitation"], "id")),
        "a membership ending here withdrew an invitation elsewhere"
    );
    let role_path = format!("{}/{}", app.path(&bystander.id), app.role_id);
    for status in [StatusCode::NO_CONTENT, StatusCode::NOT_FOUND] {
        assert_eq!(tenant.delete(&seats.admin.token, &role_path).await, status);
    }
    assert_eq!(
        role_ids(
            &tenant
                .held_by(&bystander.id, &seats.rival.token, &seats.rival_id())
                .await
        ),
        vec![app.role_id.clone()],
        "a revoke here took the role held in another organization"
    );
}

/// Ending a tier for someone who is not a member withdraws only the offer
/// named.
pub async fn app_roles_withdraw_only_the_offer_named<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let invitee = someone(&tenant).await;
    let mut offers = Vec::new();
    for role in ["member", "admin"] {
        let offered = tenant
            .invite(&seats.owner.token, &seats.id(), &invitee.email, role)
            .await;
        assert_eq!(
            offered.body["status"],
            json!("membership"),
            "{}",
            offered.body
        );
        offers.push(str_of(&offered.body["membership"], "id"));
    }
    let membership = format!(
        "/api/organizations/{}/members/{}/member",
        seats.id(),
        invitee.id
    );
    assert_eq!(
        tenant.delete(&seats.owner.token, &membership).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        tenant.offers_of(&invitee.token).await,
        offers.get(1..).unwrap_or_default().to_vec()
    );
}

/// Nothing ends while the person keeps another accepted tier there, and
/// withdrawing a pending offer ends no role.
pub async fn app_roles_end_nothing_while_another_tier_is_held<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let app = app_roles(&tenant).await;
    let seats = &app.seats;
    let stayer = tenant.seated(&app).await;
    tenant
        .seat(&seats.owner.token, &seats.id(), &stayer, "admin")
        .await;
    let owner_offer = tenant
        .invite(&seats.owner.token, &seats.id(), &stayer.email, "owner")
        .await;
    assert_eq!(
        owner_offer.body["status"],
        json!("membership"),
        "{}",
        owner_offer.body
    );
    let granted = tenant
        .grant_role(&seats.owner.token, &stayer.id, &app.role_id, &seats.id())
        .await;
    assert_eq!(granted.status, StatusCode::CREATED);
    let base = format!("/api/organizations/{}/members/{}", seats.id(), stayer.id);
    assert_eq!(
        tenant
            .delete(&seats.owner.token, &format!("{base}/member"))
            .await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        role_ids(
            &tenant
                .held_by(&stayer.id, &seats.admin.token, &seats.id())
                .await
        ),
        vec![app.role_id.clone()]
    );
    assert!(tenant.holds(&stayer.token, Some(&seats.id())).await);
    assert_eq!(
        tenant.offers_of(&stayer.token).await,
        vec![str_of(&owner_offer.body["membership"], "id")]
    );
    assert_eq!(
        tenant
            .delete(&seats.owner.token, &format!("{base}/owner"))
            .await,
        StatusCode::NO_CONTENT
    );
    assert!(tenant.offers_of(&stayer.token).await.is_empty());
    assert!(
        tenant.holds(&stayer.token, Some(&seats.id())).await,
        "withdrawing a pending offer ended a role"
    );
}

// the account API

impl<F: TenantContractFixture> Tenant<'_, F> {
    async fn patch_account(&self, access_token: &str, body: Value) -> Reply {
        self.call(
            Some(access_token),
            Method::PATCH,
            "/api/account",
            Some(body),
        )
        .await
    }

    async fn account(&self, access_token: &str) -> Value {
        self.call(Some(access_token), Method::GET, "/api/account", None)
            .await
            .body
    }
}

/// A new person's own metadata bucket is empty, and no cache keeps it.
pub async fn account_answers_an_empty_bucket_uncached<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let reply = tenant
        .call(Some(&caller.token), Method::GET, "/api/account", None)
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, json!({ "userMetadata": {} }));
    assert!(has_no_store(&reply));
}

/// A patch merges shallowly, deleting keys set to null and keeping keys it
/// does not name.
pub async fn account_merges_a_patch_shallowly<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let first = tenant
        .patch_account(
            &caller.token,
            json!({ "userMetadata": { "theme": "dark", "locale": "en", "nested": { "a": 1 } } }),
        )
        .await;
    assert_eq!(first.status, StatusCode::OK);
    assert_eq!(
        first.body,
        json!({ "userMetadata": { "theme": "dark", "locale": "en", "nested": { "a": 1 } } })
    );
    let second = tenant
        .patch_account(
            &caller.token,
            json!({ "userMetadata": { "locale": null, "nested": { "b": 2 } } }),
        )
        .await;
    assert_eq!(
        second.body,
        json!({ "userMetadata": { "theme": "dark", "nested": { "b": 2 } } })
    );
    assert_eq!(tenant.account(&caller.token).await, second.body);
}

/// Anything but a `userMetadata` object is refused.
pub async fn account_refuses_anything_but_a_metadata_object<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    for body in [
        json!({}),
        json!({ "userMetadata": ["dark"] }),
        json!({ "userMetadata": {}, "metadata": { "role": "admin" } }),
    ] {
        let reply = tenant.patch_account(&caller.token, body.clone()).await;
        assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{body}");
    }
}

/// The bucket keeps to eight levels of nesting.
pub async fn account_keeps_the_bucket_to_eight_levels<F: TenantContractFixture>(fixture: &F) {
    fn nested(levels: usize) -> Value {
        if levels <= 1 {
            json!({ "leaf": true })
        } else {
            json!({ "next": nested(levels - 1) })
        }
    }
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let deepest = tenant
        .patch_account(&caller.token, json!({ "userMetadata": nested(8) }))
        .await;
    assert_eq!(deepest.status, StatusCode::OK);
    let too_deep = tenant
        .patch_account(&caller.token, json!({ "userMetadata": nested(9) }))
        .await;
    assert_eq!(too_deep.status, StatusCode::BAD_REQUEST);
}

/// The metadata limit is measured in UTF-8 bytes, and a refusal keeps the
/// bucket as it was.
pub async fn account_measures_the_limit_in_utf8_bytes<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let notes = "界".repeat(6 * 1024);
    let reply = tenant
        .patch_account(&caller.token, json!({ "userMetadata": { "notes": notes } }))
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        tenant.account(&caller.token).await,
        json!({ "userMetadata": {} })
    );
}

/// The merged bucket keeps to sixteen kilobytes, however small each patch.
pub async fn account_keeps_the_merged_bucket_to_sixteen_kilobytes<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let half = "x".repeat(9 * 1024);
    let first = tenant
        .patch_account(&caller.token, json!({ "userMetadata": { "first": half } }))
        .await;
    assert_eq!(first.status, StatusCode::OK);
    let second = tenant
        .patch_account(&caller.token, json!({ "userMetadata": { "second": half } }))
        .await;
    assert_eq!(second.status, StatusCode::BAD_REQUEST);
    assert_eq!(
        tenant.account(&caller.token).await,
        json!({ "userMetadata": { "first": half } })
    );
}

/// The account API refuses a caller with no bearer token.
pub async fn account_refuses_a_caller_with_no_bearer_token<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let reply = tenant.call(None, Method::GET, "/api/account", None).await;
    assert_eq!(reply.status, StatusCode::UNAUTHORIZED);
}

// the account sessions API

impl<F: TenantContractFixture> Tenant<'_, F> {
    async fn sessions_of(&self, access_token: &str) -> Vec<Value> {
        let reply = self
            .call(
                Some(access_token),
                Method::GET,
                "/api/account/sessions",
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body["sessions"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    async fn signed_up(&self) -> String {
        self.fixture
            .add_user(
                &[],
                TenantContractProfile {
                    email: Some(new_email()),
                    ..TenantContractProfile::default()
                },
            )
            .await
    }

    async fn sign_in_again(&self, user_id: &str) -> TenantContractTokens {
        self.fixture
            .sign_in(user_id, None, TenantContractSignInOptions::same_browser())
            .await
    }

    async fn is_active(&self, access_token: &str) -> bool {
        self.introspect(access_token).await["active"] == json!(true)
    }
}

fn current_of(sessions: &[Value]) -> Vec<String> {
    sessions
        .iter()
        .filter(|session| session["current"] == json!(true))
        .map(|session| str_of(session, "id"))
        .collect()
}

fn currents(sessions: &[Value]) -> Vec<Value> {
    sessions
        .iter()
        .map(|session| session["current"].clone())
        .collect()
}

fn session_ids(sessions: &[Value]) -> Vec<String> {
    let mut ids: Vec<String> = sessions
        .iter()
        .map(|session| str_of(session, "id"))
        .collect();
    ids.sort();
    ids
}

/// Every sign-in is listed as a session, the credential's own first.
pub async fn sessions_lists_every_sign_in_the_credentials_own_first<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let first = tenant.sign_in(&id, None).await;
    let second = tenant.sign_in(&id, None).await;
    let listed = tenant.sessions_of(&second.access_token).await;
    assert_eq!(listed.len(), 2);
    let ids: Vec<String> = listed.iter().map(|session| str_of(session, "id")).collect();
    assert_eq!(
        current_of(&listed),
        ids.get(..1).unwrap_or_default().to_vec()
    );
    let mut keys: Vec<&str> = listed
        .first()
        .and_then(Value::as_object)
        .map(|session| session.keys().map(String::as_str).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "createdAt",
            "current",
            "id",
            "ipAddress",
            "lastActiveAt",
            "userAgent"
        ]
    );
    let from_first = tenant.sessions_of(&first.access_token).await;
    assert_eq!(session_ids(&from_first), session_ids(&listed));
    assert_eq!(
        current_of(&from_first),
        ids.get(1..2).unwrap_or_default().to_vec()
    );
}

/// Another browser signing in leaves an earlier sign-in's credential live.
pub async fn sessions_keeps_an_earlier_sign_in_live_across_browsers<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let first = tenant.sign_in(&id, None).await;
    let second = tenant.sign_in(&id, None).await;
    assert!(tenant.is_active(&first.access_token).await);
    assert!(tenant.is_active(&second.access_token).await);
    let from_first = tenant.sessions_of(&first.access_token).await;
    let from_second = tenant.sessions_of(&second.access_token).await;
    assert_eq!(from_first.len(), 2);
    assert_eq!(current_of(&from_first).len(), 1);
    assert_ne!(
        current_of(&from_first),
        current_of(&from_second),
        "two browsers' sign-ins shared one login session"
    );
}

/// A refreshed credential stays on the session it was issued from.
pub async fn sessions_keeps_a_refreshed_credential_on_its_session<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let first = tenant.sign_in(&id, None).await;
    tenant.sign_in(&id, None).await;
    let issued_from = current_of(&tenant.sessions_of(&first.access_token).await);
    let refreshed = tenant.refresh(&first.refresh_token).await;
    assert_eq!(refreshed.status, StatusCode::OK, "{}", refreshed.body);
    let access_token = str_of(&refreshed.body, "access_token");
    assert_eq!(
        current_of(&tenant.sessions_of(&access_token).await),
        issued_from
    );
}

/// Ending the caller's own session is refused.
pub async fn sessions_refuses_to_end_the_callers_own<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let tokens = tenant.sign_in(&id, None).await;
    let own = current_of(&tenant.sessions_of(&tokens.access_token).await).concat();
    let reply = tenant
        .call(
            Some(&tokens.access_token),
            Method::DELETE,
            &format!("/api/account/sessions/{own}"),
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.body["reason"], json!("current_session"));
}

/// Ending another of the caller's sessions ends every token issued from it.
pub async fn sessions_ends_another_session_and_its_tokens<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let other = tenant.sign_in(&id, None).await;
    let current = tenant.sign_in(&id, None).await;
    let other_session = current_of(&tenant.sessions_of(&other.access_token).await).concat();
    let ended = tenant
        .call(
            Some(&current.access_token),
            Method::DELETE,
            &format!("/api/account/sessions/{other_session}"),
            None,
        )
        .await;
    assert_eq!(ended.status, StatusCode::NO_CONTENT);
    assert!(!tenant.is_active(&other.access_token).await);
    assert_eq!(
        tenant.refresh(&other.refresh_token).await.status,
        StatusCode::BAD_REQUEST
    );
    assert_eq!(
        currents(&tenant.sessions_of(&current.access_token).await),
        [json!(true)]
    );
}

/// Another person's session, an unknown id and a malformed id are answered
/// with 404.
pub async fn sessions_answers_anothers_or_unknown_sessions_as_not_found<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let stranger = someone(&tenant).await;
    let theirs = current_of(&tenant.sessions_of(&stranger.token).await).concat();
    for session_id in [theirs, random_uuid(), "not-a-session".to_owned()] {
        let reply = tenant
            .call(
                Some(&caller.token),
                Method::DELETE,
                &format!("/api/account/sessions/{session_id}"),
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::NOT_FOUND, "{session_id}");
    }
    assert_eq!(tenant.sessions_of(&stranger.token).await.len(), 1);
}

/// Revoking the others ends every other session and keeps the caller's.
pub async fn sessions_ends_every_other_session<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let first = tenant.sign_in(&id, None).await;
    tenant.sign_in(&id, None).await;
    let kept = tenant.sign_in(&id, None).await;
    let reply = tenant
        .call(
            Some(&kept.access_token),
            Method::POST,
            "/api/account/sessions/revoke-others",
            None,
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert_eq!(reply.body, json!({ "revoked": 2 }));
    assert_eq!(
        currents(&tenant.sessions_of(&kept.access_token).await),
        [json!(true)]
    );
    assert!(!tenant.is_active(&first.access_token).await);
}

/// Revoking a token issued from a login session ends that session.
pub async fn sessions_ends_with_a_revoked_token<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let revoked = tenant.sign_in(&id, None).await;
    let kept = tenant.sign_in(&id, None).await;
    let endpoint = tenant.endpoint("revocation_endpoint");
    let reply = tenant
        .form(
            &endpoint,
            Some(&tenant.client_auth()),
            &[
                ("token", &revoked.refresh_token),
                ("token_type_hint", "refresh_token"),
            ],
        )
        .await;
    assert_eq!(reply.status, StatusCode::OK);
    assert!(!tenant.is_active(&revoked.access_token).await);
    assert_eq!(
        currents(&tenant.sessions_of(&kept.access_token).await),
        [json!(true)]
    );
}

/// The same browser signing in again revokes its login session's earlier
/// credential.
pub async fn sessions_revokes_the_earlier_credential_of_the_same_browser<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let id = tenant.signed_up().await;
    let first = tenant.sign_in(&id, None).await;
    let again = tenant.sign_in_again(&id).await;
    assert!(!tenant.is_active(&first.access_token).await);
    assert_eq!(
        tenant.refresh(&first.refresh_token).await.status,
        StatusCode::BAD_REQUEST
    );
    assert!(tenant.is_active(&again.access_token).await);
    assert_eq!(
        currents(&tenant.sessions_of(&again.access_token).await),
        [json!(true)]
    );
}

/// Revoking the others refuses a body that names anything.
pub async fn sessions_refuses_a_body_that_names_anything<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let reply = tenant
        .call(
            Some(&caller.token),
            Method::POST,
            "/api/account/sessions/revoke-others",
            Some(json!({ "userId": caller.id })),
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST);
}

// the linked accounts API

impl<F: TenantContractFixture> Tenant<'_, F> {
    async fn linked_of(&self, access_token: &str) -> Value {
        let reply = self
            .call(
                Some(access_token),
                Method::GET,
                "/api/account/linked-accounts",
                None,
            )
            .await;
        assert_eq!(reply.status, StatusCode::OK, "{}", reply.body);
        reply.body
    }

    async fn unlink(&self, access_token: &str, identity_id: &str) -> Reply {
        self.call(
            Some(access_token),
            Method::DELETE,
            &format!("/api/account/linked-accounts/{identity_id}"),
            None,
        )
        .await
    }
}

/// A person's linked accounts are listed with whether they have a password.
pub async fn linked_accounts_lists_them_and_the_password<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let email = new_email();
    let linked = fixture
        .link_account(&caller.id, "github", Some(&email))
        .await;
    let body = tenant.linked_of(&caller.token).await;
    assert_eq!(body["hasPassword"], json!(true));
    assert!(body["connectable"].is_array());
    let identities = body["identities"].as_array().cloned().unwrap_or_default();
    assert_eq!(identities.len(), 1);
    let identity = identities.first().cloned().unwrap_or_default();
    assert_eq!(identity["id"], json!(linked));
    assert_eq!(identity["provider"], json!("github"));
    assert_eq!(identity["email"], json!(email));
    assert!(
        !is_falsy(&identity["displayName"]),
        "a linked account names its provider"
    );
    assert!(
        !is_falsy(&identity["createdAt"]),
        "a linked account says when it was linked"
    );
}

/// A linked account is disconnected while a password remains.
pub async fn linked_accounts_disconnects_one_while_a_password_remains<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let linked = fixture.link_account(&caller.id, "github", None).await;
    assert_eq!(
        tenant.unlink(&caller.token, &linked).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        tenant.linked_of(&caller.token).await["identities"],
        json!([])
    );
}

/// Disconnecting a person's last way to sign in is refused.
pub async fn linked_accounts_refuses_to_disconnect_the_last_way_in<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let id = fixture
        .add_user(
            &[],
            TenantContractProfile {
                email: Some(new_email()),
                password: false,
                ..TenantContractProfile::default()
            },
        )
        .await;
    let linked = fixture.link_account(&id, "github", None).await;
    let tokens = tenant.sign_in(&id, None).await;
    assert_eq!(
        tenant.linked_of(&tokens.access_token).await["hasPassword"],
        json!(false)
    );
    let reply = tenant.unlink(&tokens.access_token, &linked).await;
    assert_eq!(reply.status, StatusCode::CONFLICT);
    assert_eq!(reply.body["reason"], json!("last_method"));
    assert_eq!(
        ids_of(&tenant.linked_of(&tokens.access_token).await["identities"]),
        [linked]
    );
}

/// Another person's linked account, an unknown id and a malformed id are
/// answered with 404.
pub async fn linked_accounts_answers_anothers_or_unknown_ids_as_not_found<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let caller = someone(&tenant).await;
    let stranger = someone(&tenant).await;
    let theirs = fixture.link_account(&stranger.id, "github", None).await;
    for identity_id in [theirs.clone(), random_uuid(), "not-an-id".to_owned()] {
        assert_eq!(
            tenant.unlink(&caller.token, &identity_id).await.status,
            StatusCode::NOT_FOUND,
            "{identity_id}"
        );
    }
    assert_eq!(
        ids_of(&tenant.linked_of(&stranger.token).await["identities"]),
        [theirs]
    );
}

// client credentials and the resource-grants API

const ORGANIZATIONS_READ: &str = "identity:organizations:read";

/// Machine applications, a person and grants on resources whose ids are
/// this case's own, so a shared tenant's other grants never show.
struct Machines {
    reader: TenantContractClient,
    unassigned: TenantContractClient,
    reader_token: String,
    world: World,
    direct: String,
    shared: String,
    ranked: String,
}

fn grants_query(resource_id: &str) -> String {
    format!("type=contract_document&id={resource_id}")
}

impl<F: TenantContractFixture> Tenant<'_, F> {
    async fn confidential_client(
        &self,
        permissions: Vec<TenantContractMachinePermission>,
    ) -> TenantContractClient {
        let client = self
            .fixture
            .add_machine_client(TenantContractMachineClientOptions {
                scopes: vec![ORGANIZATIONS_READ.to_owned()],
                permissions,
                confidential: true,
            })
            .await;
        assert!(
            client.secret.is_some(),
            "a confidential application is issued a secret"
        );
        client
    }

    async fn machine_token(&self, client: &TenantContractClient, scope: Option<&str>) -> Reply {
        let endpoint = self.endpoint("token_endpoint");
        let mut fields = vec![("grant_type", "client_credentials")];
        let authorization = match &client.secret {
            Some(secret) => Some(encode_basic_auth(&client.id, secret)),
            None => {
                fields.push(("client_id", &client.id));
                None
            }
        };
        if let Some(scope) = scope {
            fields.push(("scope", scope));
        }
        self.form(&endpoint, authorization.as_deref(), &fields)
            .await
    }

    async fn issued_to(&self, client: &TenantContractClient, scope: Option<&str>) -> String {
        let issued = self.machine_token(client, scope).await;
        assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
        let token = str_of(&issued.body, "access_token");
        assert!(!token.is_empty());
        token
    }

    async fn introspect_as(&self, client: &TenantContractClient, access_token: &str) -> Value {
        let endpoint = self.endpoint("introspection_endpoint");
        let authorization =
            encode_basic_auth(&client.id, client.secret.as_deref().unwrap_or_default());
        let reply = self
            .form(&endpoint, Some(&authorization), &[("token", access_token)])
            .await;
        assert_eq!(reply.status, StatusCode::OK);
        reply.body
    }

    async fn grants_on(&self, access_token: Option<&str>, query: &str) -> Reply {
        self.call(
            access_token,
            Method::GET,
            &format!("/api/resource-grants?{query}"),
            None,
        )
        .await
    }

    async fn machines(&self) -> Machines {
        let world = seed(self).await;
        let run = random_hex(8);
        let direct = format!("direct-{run}");
        let shared = format!("shared-{run}");
        let ranked = format!("ranked-{run}");
        let grants = [
            (
                &direct,
                "contract:read",
                TenantContractSubject::User(world.outsider.clone()),
            ),
            (
                &shared,
                "contract:write",
                TenantContractSubject::Organization(world.home.clone()),
            ),
            (
                &ranked,
                "contract:review",
                TenantContractSubject::User(world.member.clone()),
            ),
            (
                &ranked,
                "contract:share",
                TenantContractSubject::User(world.outsider.clone()),
            ),
            (
                &ranked,
                "contract:approve",
                TenantContractSubject::User(world.leaver.clone()),
            ),
            (
                &ranked,
                "contract:comment",
                TenantContractSubject::User(world.solo.clone()),
            ),
            (
                &ranked,
                "contract:audit",
                TenantContractSubject::Organization(world.home.clone()),
            ),
        ];
        for (resource_id, permission, subject) in grants {
            self.fixture
                .grant(TenantContractGrant {
                    resource_type: "contract_document".to_owned(),
                    resource_id: resource_id.clone(),
                    subject,
                    permissions: vec![permission.to_owned()],
                })
                .await;
        }
        let reader = self
            .confidential_client(vec![TenantContractMachinePermission::ResourceGrantsRead])
            .await;
        let unassigned = self.confidential_client(Vec::new()).await;
        let reader_token = self.issued_to(&reader, Some(ORGANIZATIONS_READ)).await;
        Machines {
            reader,
            unassigned,
            reader_token,
            world,
            direct,
            shared,
            ranked,
        }
    }
}

fn refused_fields(reply: &Reply) -> Vec<String> {
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    reply.body["fieldErrors"]
        .as_object()
        .map(|fields| fields.keys().cloned().collect())
        .unwrap_or_default()
}

/// A machine token has no refresh token and names no person and no
/// organization.
pub async fn machine_tokens_name_no_person_or_organization<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let issued = tenant
        .machine_token(&machines.reader, Some(ORGANIZATIONS_READ))
        .await;
    assert_eq!(issued.status, StatusCode::OK, "{}", issued.body);
    assert_eq!(issued.body["token_type"], json!("Bearer"));
    let token = str_of(&issued.body, "access_token");
    assert!(!token.is_empty());
    assert!(
        issued.body.get("refresh_token").is_none(),
        "a machine token has no refresh token"
    );
    let claims = tenant.introspect_as(&machines.reader, &token).await;
    assert_eq!(claims["active"], json!(true));
    assert_eq!(claims["client_id"], json!(machines.reader.id));
    assert_eq!(claims["scope"], json!(ORGANIZATIONS_READ));
    assert!(is_falsy(&claims["sub"]), "a machine token names no person");
    assert!(
        is_falsy(&claims["username"]),
        "a machine token names no person"
    );
    assert!(
        is_falsy(&claims["org_id"]),
        "a machine token belongs to no organization"
    );
    assert!(sorted(&claims["permissions"]).is_empty());
}

/// Another application introspecting a machine token is told it is
/// inactive.
pub async fn machine_tokens_are_inactive_to_another_application<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let claims = tenant
        .introspect_as(&machines.unassigned, &machines.reader_token)
        .await;
    assert_eq!(claims, json!({ "active": false }));
}

/// A public application, which has no secret, is refused the grant.
pub async fn machine_tokens_refuse_a_public_application<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let open = fixture
        .add_machine_client(TenantContractMachineClientOptions {
            scopes: vec![ORGANIZATIONS_READ.to_owned()],
            permissions: Vec::new(),
            confidential: false,
        })
        .await;
    assert!(
        open.secret.is_none(),
        "a public application is issued no secret"
    );
    let refused = tenant.machine_token(&open, Some(ORGANIZATIONS_READ)).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "{}", refused.body);
    assert_eq!(refused.body["error"], json!("invalid_client"));
    assert!(is_falsy(&refused.body["access_token"]));
}

/// An application not registered for the grant is refused it, and a
/// machine token is refused an OIDC scope or one outside its allowlist.
pub async fn machine_tokens_refuse_unregistered_clients_and_scopes<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let interactive = tenant
        .machine_token(&fixture.client(), Some(ORGANIZATIONS_READ))
        .await;
    assert_eq!(interactive.status, StatusCode::BAD_REQUEST);
    assert_eq!(interactive.body["error"], json!("unauthorized_client"));
    let wider = format!("{ORGANIZATIONS_READ} identity:organizations:write");
    for scope in ["openid", wider.as_str()] {
        let refused = tenant.machine_token(&machines.reader, Some(scope)).await;
        assert_eq!(refused.status, StatusCode::BAD_REQUEST, "{scope}");
        assert_eq!(refused.body["error"], json!("invalid_scope"), "{scope}");
    }
}

/// `organization_id` is accepted on the `refresh_token` grant alone.
pub async fn machine_tokens_refuse_an_organization_id<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let endpoint = tenant.endpoint("token_endpoint");
    let secret = machines.reader.secret.clone().unwrap_or_default();
    let reply = tenant
        .form(
            &endpoint,
            Some(&encode_basic_auth(&machines.reader.id, &secret)),
            &[
                ("grant_type", "client_credentials"),
                ("scope", ORGANIZATIONS_READ),
                ("organization_id", &machines.world.home),
            ],
        )
        .await;
    assert_eq!(reply.status, StatusCode::BAD_REQUEST, "{}", reply.body);
    assert_eq!(reply.body["error"], json!("invalid_request"));
}

/// A machine token is refused wherever the tenant answers for a person.
pub async fn machine_tokens_are_refused_where_a_person_is_answered_for<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let token = machines.reader_token.as_str();
    let checked = tenant
        .ask(
            token,
            "/api/check",
            json!({ "permissions": ["contract:tenant"] }),
        )
        .await;
    assert_eq!(checked.status, StatusCode::FORBIDDEN);
    assert_eq!(checked.body["reason"], json!("machine_token"));
    let batch = tenant
        .ask(
            token,
            "/api/check/batch",
            json!({
                "permissions": ["contract:read"],
                "resource": { "type": "contract_document", "ids": [machines.direct] },
            }),
        )
        .await;
    assert_eq!(batch.status, StatusCode::FORBIDDEN);
    assert_eq!(batch.body["reason"], json!("machine_token"));
    for path in ["/api/memberships", "/api/account"] {
        let reply = tenant.call(Some(token), Method::GET, path, None).await;
        assert_eq!(reply.status, StatusCode::FORBIDDEN, "{path}");
        assert_eq!(reply.body["reason"], json!("machine_token"), "{path}");
    }
    let organizations = tenant
        .call(Some(token), Method::GET, "/api/organizations", None)
        .await;
    assert_eq!(organizations.status, StatusCode::FORBIDDEN);
    let configuration = tenant
        .send(
            Method::GET,
            "/.well-known/openid-configuration",
            None,
            None,
            None,
        )
        .await;
    let userinfo_endpoint = str_of(&configuration.body, "userinfo_endpoint");
    let userinfo = tenant
        .send(
            Method::GET,
            &userinfo_endpoint,
            Some(&format!("Bearer {token}")),
            None,
            None,
        )
        .await;
    assert_eq!(userinfo.status, StatusCode::UNAUTHORIZED);
}

/// The listing names who holds a grant on a resource, roles named, and is
/// empty where nobody does.
pub async fn resource_grants_lists_who_holds_a_grant<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let token = Some(machines.reader_token.as_str());
    let direct = tenant
        .grants_on(token, &grants_query(&machines.direct))
        .await;
    assert_eq!(direct.status, StatusCode::OK, "{}", direct.body);
    assert!(has_no_store(&direct));
    assert_eq!(
        direct.body["resource"],
        json!({ "type": "contract_document", "id": machines.direct })
    );
    let grants = direct.body["grants"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    assert_eq!(grants.len(), 1);
    let held = grants.first().cloned().unwrap_or_default();
    let mut keys: Vec<&str> = held
        .as_object()
        .map(|row| row.keys().map(String::as_str).collect())
        .unwrap_or_default();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "builtInRole",
            "id",
            "roleId",
            "roleName",
            "roleSlug",
            "subjectActive",
            "subjectId",
            "subjectName",
            "subjectRole",
            "subjectType",
        ]
    );
    assert_eq!(held["subjectType"], json!("user"));
    assert_eq!(held["subjectId"], json!(machines.world.outsider));
    assert_eq!(held["subjectRole"], Value::Null);
    assert_eq!(held["subjectActive"], json!(true));
    for field in ["subjectName", "id", "roleId", "roleSlug", "roleName"] {
        assert!(!is_falsy(&held[field]), "a grant names its {field}");
    }
    assert_eq!(held["builtInRole"], Value::Null);

    let shared = tenant
        .grants_on(token, &grants_query(&machines.shared))
        .await;
    assert_eq!(shared.status, StatusCode::OK);
    let subjects: Vec<(String, String)> = shared.body["grants"]
        .as_array()
        .map(|rows| {
            rows.iter()
                .map(|row| (str_of(row, "subjectType"), str_of(row, "subjectId")))
                .collect()
        })
        .unwrap_or_default();
    assert_eq!(
        subjects,
        [("organization".to_owned(), machines.world.home.clone())]
    );

    let nobody = tenant
        .grants_on(token, &grants_query(&format!("nobody-{}", random_uuid())))
        .await;
    assert_eq!(nobody.status, StatusCode::OK);
    assert_eq!(nobody.body["grants"], json!([]));
}

/// The grants on one resource are listed in role-name order.
pub async fn resource_grants_lists_in_role_name_order<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let ranked = tenant
        .grants_on(
            Some(&machines.reader_token),
            &grants_query(&machines.ranked),
        )
        .await;
    assert_eq!(ranked.status, StatusCode::OK, "{}", ranked.body);
    let rows = ranked.body["grants"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let mut subjects: Vec<String> = rows.iter().map(|row| str_of(row, "subjectId")).collect();
    subjects.sort();
    let world = &machines.world;
    let mut expected = vec![
        world.member.clone(),
        world.outsider.clone(),
        world.leaver.clone(),
        world.solo.clone(),
        world.home.clone(),
    ];
    expected.sort();
    assert_eq!(subjects, expected);
    let names: Vec<String> = rows.iter().map(|row| str_of(row, "roleName")).collect();
    let mut distinct = names.clone();
    distinct.sort();
    distinct.dedup();
    assert_eq!(
        distinct.len(),
        names.len(),
        "each grant confers a role of its own"
    );
    let mut ordered = names.clone();
    ordered.sort_by_key(|name| name.to_lowercase());
    assert_eq!(names, ordered);
}

/// The listing is hidden from a machine token without the permission or
/// the scope, and refused to a person's token and to no token.
pub async fn resource_grants_hides_the_listing_from_other_callers<F: TenantContractFixture>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let query = grants_query(&machines.direct);
    let without_permission = tenant
        .issued_to(&machines.unassigned, Some(ORGANIZATIONS_READ))
        .await;
    assert_eq!(
        tenant
            .grants_on(Some(&without_permission), &query)
            .await
            .status,
        StatusCode::NOT_FOUND
    );
    let without_scope = tenant.issued_to(&machines.reader, None).await;
    assert_eq!(
        tenant.grants_on(Some(&without_scope), &query).await.status,
        StatusCode::NOT_FOUND
    );
    let tokens = tenant.sign_in(&machines.world.member, None).await;
    let person = tenant.grants_on(Some(&tokens.access_token), &query).await;
    assert_eq!(person.status, StatusCode::FORBIDDEN);
    assert_eq!(person.body["reason"], json!("user_token"));
    assert_eq!(
        tenant.grants_on(None, &query).await.status,
        StatusCode::UNAUTHORIZED
    );
}

/// A resource type the tenant has not registered, and a resource missing
/// its id, are refused.
pub async fn resource_grants_refuses_an_unregistered_type_or_missing_id<
    F: TenantContractFixture,
>(
    fixture: &F,
) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let token = Some(machines.reader_token.as_str());
    let unregistered = tenant
        .grants_on(token, "type=contract_unregistered&id=direct")
        .await;
    assert_eq!(refused_fields(&unregistered), ["type"]);
    let missing = tenant.grants_on(token, "type=contract_document").await;
    assert_eq!(refused_fields(&missing), ["resource"]);
}

/// The type is bounded to 64 characters and the id to 255, refusing ASCII
/// control characters and no other.
pub async fn resource_grants_bounds_the_type_and_id<F: TenantContractFixture>(fixture: &F) {
    let tenant = Tenant::new(fixture).await;
    let machines = tenant.machines().await;
    let token = Some(machines.reader_token.as_str());
    let long = tenant
        .grants_on(token, &format!("type={}&id=direct", "t".repeat(65)))
        .await;
    assert_eq!(refused_fields(&long), ["resource"]);
    let longest = tenant
        .grants_on(token, &format!("type={}&id=direct", "t".repeat(64)))
        .await;
    assert_eq!(refused_fields(&longest), ["type"]);
    let query = |id: &str| {
        url::form_urlencoded::Serializer::new(String::new())
            .append_pair("type", "contract_document")
            .append_pair("id", id)
            .finish()
    };
    let wide = tenant.grants_on(token, &query(&"i".repeat(256))).await;
    assert_eq!(refused_fields(&wide), ["resource"]);
    let widest = tenant.grants_on(token, &query(&"i".repeat(255))).await;
    assert_eq!(widest.status, StatusCode::OK, "{}", widest.body);
    assert_eq!(widest.body["grants"], json!([]));
    let control = tenant.grants_on(token, &query("tab\there")).await;
    assert_eq!(refused_fields(&control), ["resource"]);
    let unicode = tenant.grants_on(token, &query("next\u{0085}line")).await;
    assert_eq!(unicode.status, StatusCode::OK, "{}", unicode.body);
    assert_eq!(unicode.body["grants"], json!([]));
}
