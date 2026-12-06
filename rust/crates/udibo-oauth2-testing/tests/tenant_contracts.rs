//! The tenant contract suite against [`FakeTenant`].
#![cfg(feature = "tenant")]
#![allow(
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test fixtures fail by panicking"
)]

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use serde_json::Value;
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::models::GrantType;
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier};
use udibo_oauth2::services::async_trait;
use udibo_oauth2::transport::HttpClient;
use udibo_oauth2_testing::contract::{
    Fixture, TenantContractClient, TenantContractFixture, TenantContractGrant,
    TenantContractMachineClientOptions, TenantContractMachinePermission, TenantContractProfile,
    TenantContractSignInOptions, TenantContractSubject, TenantContractTokens,
    TenantDeregisterFixture, run_tenant_contract_tests, run_tenant_deregister_contract_tests,
};
use udibo_oauth2_testing::tenant::{
    FakeTenant, FakeTenantClient, FakeTenantGrant, FakeTenantLinkedAccount,
    FakeTenantMachinePermission, FakeTenantMembership, FakeTenantOptions, FakeTenantOrganization,
    FakeTenantOrganizationRole, FakeTenantSignIn, FakeTenantSubject, FakeTenantUser,
};

const ISSUER: &str = "http://tenant.localhost";
const CLIENT_ID: &str = "contract-app";
const CLIENT_SECRET: &str = "contract-secret";
const REDIRECT_URI: &str = "http://app.localhost/callback";

struct Fake {
    tenant: FakeTenant,
    browser: Mutex<(Option<String>, Option<String>)>,
}

fn new_id() -> String {
    udibo_oauth2::crypto::random_token(12)
}

#[async_trait]
impl Fixture for Fake {
    async fn new() -> Self {
        let tenant = FakeTenant::new(FakeTenantOptions::new(ISSUER)).unwrap();
        tenant
            .add_client(
                FakeTenantClient::new(CLIENT_ID)
                    .with_secret(CLIENT_SECRET)
                    .with_redirect_uris([REDIRECT_URI]),
            )
            .unwrap();
        Self {
            tenant,
            browser: Mutex::new((None, None)),
        }
    }
}

#[async_trait]
impl TenantContractFixture for Fake {
    fn issuer(&self) -> String {
        self.tenant.issuer().to_owned()
    }

    fn client(&self) -> TenantContractClient {
        TenantContractClient {
            id: CLIENT_ID.to_owned(),
            secret: Some(CLIENT_SECRET.to_owned()),
        }
    }

    fn http(&self) -> Arc<dyn HttpClient> {
        Arc::new(self.tenant.clone())
    }

    async fn add_user(&self, permissions: &[&str], profile: TenantContractProfile) -> String {
        let id = new_id();
        let mut user = FakeTenantUser::new(&id, &id)
            .with_permissions(permissions.iter().copied())
            .with_password(profile.password);
        if let Some(email) = profile.email {
            user = user.with_email(email, profile.email_verified);
        }
        self.tenant.add_user(user).unwrap();
        id
    }

    async fn link_account(&self, user_id: &str, provider: &str, email: Option<&str>) -> String {
        let mut account = FakeTenantLinkedAccount::new(provider);
        if let Some(email) = email {
            account = account.with_email(email);
        }
        self.tenant.link_account(user_id, account).unwrap()
    }

    async fn add_organization(&self) -> String {
        let id = new_id();
        self.tenant
            .add_organization(FakeTenantOrganization::new(
                &id,
                format!("org-{}", id.to_lowercase().replace('_', "-")),
            ))
            .unwrap();
        id
    }

    async fn add_member(&self, organization_id: &str, user_id: &str, permissions: &[&str]) {
        self.tenant
            .add_member(
                organization_id,
                user_id,
                FakeTenantMembership::new()
                    .with_roles(["member"])
                    .with_permissions(permissions.iter().copied()),
            )
            .unwrap();
    }

    async fn remove_member(&self, organization_id: &str, user_id: &str) {
        self.tenant.remove_member(organization_id, user_id);
    }

    async fn add_role(&self, permissions: &[&str]) -> String {
        self.tenant
            .define_organization_role(FakeTenantOrganizationRole::new(
                format!("contract-{}", new_id().to_lowercase().replace('_', "-")),
                permissions.iter().copied(),
            ))
            .unwrap()
    }

    async fn grant(&self, grant: TenantContractGrant) {
        self.tenant.register_resource_type(&grant.resource_type);
        let subject = match grant.subject {
            TenantContractSubject::User(id) => FakeTenantSubject::User(id),
            TenantContractSubject::Organization(id) => FakeTenantSubject::Organization(id),
        };
        self.tenant.grant(FakeTenantGrant::new(
            grant.resource_type,
            grant.resource_id,
            subject,
            grant.permissions,
        ));
    }

    async fn sign_in(
        &self,
        user_id: &str,
        organization_id: Option<&str>,
        options: TenantContractSignInOptions,
    ) -> TenantContractTokens {
        let cookie = {
            let mut browser = self.browser.lock().unwrap();
            if options.same_browser {
                assert_eq!(
                    browser.0.as_deref(),
                    Some(user_id),
                    "same_browser continues only the latest sign-in"
                );
            } else {
                let mut sign_in = FakeTenantSignIn::new();
                if let Some(organization_id) = organization_id {
                    sign_in = sign_in.in_organization(organization_id);
                }
                self.tenant.sign_in_as(Some(user_id), sign_in);
                *browser = (Some(user_id.to_owned()), None);
            }
            browser.1.clone()
        };
        let verifier = generate_code_verifier();
        let mut authorize = url::Url::parse(&format!("{ISSUER}/api/oauth2/authorize")).unwrap();
        authorize
            .query_pairs_mut()
            .append_pair("response_type", "code")
            .append_pair("client_id", CLIENT_ID)
            .append_pair("redirect_uri", REDIRECT_URI)
            .append_pair("scope", "openid offline_access")
            .append_pair("state", "contract")
            .append_pair("code_challenge", &generate_code_challenge(&verifier))
            .append_pair("code_challenge_method", "S256");
        if options.same_browser
            && let Some(organization_id) = organization_id
        {
            authorize
                .query_pairs_mut()
                .append_pair("organization", organization_id);
        }
        let mut request = http::Request::get(authorize.as_str());
        if let Some(cookie) = &cookie {
            request = request.header("cookie", cookie);
        }
        let redirect = self
            .tenant
            .handle(request.body(Bytes::new()).unwrap())
            .await;
        if let Some(set_cookie) = redirect.headers().get("set-cookie") {
            let pair = set_cookie
                .to_str()
                .unwrap()
                .split(';')
                .next()
                .unwrap()
                .to_owned();
            self.browser.lock().unwrap().1 = Some(pair);
        }
        let location = redirect.headers()["location"].to_str().unwrap();
        let code = url::Url::parse(location)
            .unwrap()
            .query_pairs()
            .find(|(name, _)| name == "code")
            .map(|(_, code)| code.into_owned())
            .unwrap_or_else(|| panic!("authorize issued a code: {location}"));
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("grant_type", "authorization_code")
            .append_pair("code", &code)
            .append_pair("redirect_uri", REDIRECT_URI)
            .append_pair("code_verifier", &verifier)
            .finish();
        let response = self
            .tenant
            .handle(
                http::Request::post(format!("{ISSUER}/api/oauth2/token"))
                    .header("authorization", encode_basic_auth(CLIENT_ID, CLIENT_SECRET))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Bytes::from(body))
                    .unwrap(),
            )
            .await;
        let tokens: Value = serde_json::from_slice(response.body()).unwrap();
        assert_eq!(response.status(), 200, "{tokens}");
        TenantContractTokens {
            access_token: tokens["access_token"].as_str().unwrap().to_owned(),
            refresh_token: tokens["refresh_token"].as_str().unwrap().to_owned(),
        }
    }

    async fn add_machine_client(
        &self,
        options: TenantContractMachineClientOptions,
    ) -> TenantContractClient {
        let id = format!("contract-machine-{}", new_id());
        let secret = options.confidential.then(new_id);
        let mut client = FakeTenantClient::new(&id)
            .with_grants([GrantType::ClientCredentials])
            .with_scopes(options.scopes)
            .with_machine_permissions(options.permissions.iter().map(
                |permission| match permission {
                    TenantContractMachinePermission::ResourceGrantsRead => {
                        FakeTenantMachinePermission::ResourceGrantsRead
                    }
                    _ => FakeTenantMachinePermission::ResourceGrantsRead,
                },
            ));
        if let Some(secret) = &secret {
            client = client.with_secret(secret);
        }
        self.tenant.add_client(client).unwrap();
        TenantContractClient { id, secret }
    }
}

#[async_trait]
impl TenantDeregisterFixture for Fake {
    async fn deregister_permission(&self, key: &str) {
        self.tenant.deregister_permission(key);
    }
}

run_tenant_contract_tests!(Fake);
run_tenant_deregister_contract_tests!(Fake);
