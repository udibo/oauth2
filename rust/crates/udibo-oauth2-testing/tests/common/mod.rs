//! The in-memory fixture the contract tests share.
#![allow(dead_code, unreachable_pub, reason = "each test file uses part of it")]
#![allow(clippy::unwrap_used, reason = "test fixture")]

use std::sync::Arc;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::models::Client;
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{
    AuthorizationCodeService, ClientService, DeviceAuthorizationService, UserService, async_trait,
};
use udibo_oauth2_testing::contract::{
    AuthorizationCodeFixture, DeviceAuthorizationFixture, ServicesFixture,
};
use udibo_oauth2_testing::{
    MemoryAuthorizationCodeService, MemoryClientService, MemoryDeviceAuthorizationService,
    MemoryUserService, MemoryUserShape,
};

#[derive(Clone, Debug)]
pub struct TestClient {
    pub id: String,
    pub grants: Vec<String>,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[String] {
        &self.grants
    }
}

#[derive(Clone, Debug)]
pub struct TestUser {
    pub id: String,
    pub username: String,
}

impl MemoryUserShape for TestUser {
    fn id(&self) -> &str {
        &self.id
    }

    fn username(&self) -> &str {
        &self.username
    }
}

#[derive(Clone, Debug)]
pub struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

pub struct Memory {
    pub users: Arc<MemoryUserService<App>>,
    pub clients: Arc<MemoryClientService<App>>,
    pub codes: Box<dyn AuthorizationCodeService<App>>,
    pub devices: Box<dyn DeviceAuthorizationService<App>>,
}

#[async_trait]
impl ServicesFixture for Memory {
    type Types = App;

    async fn new() -> Self {
        let users = Arc::new(MemoryUserService::new());
        let clients = Arc::new(MemoryClientService::new(users.clone()));
        Self {
            codes: Box::new(MemoryAuthorizationCodeService::new(
                clients.clone(),
                users.clone(),
            )),
            devices: Box::new(MemoryDeviceAuthorizationService::new(
                clients.clone(),
                users.clone(),
            )),
            users,
            clients,
        }
    }

    fn user_service(&self) -> &dyn UserService<App> {
        &*self.users
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        &*self.clients
    }

    async fn add_user(&self, user: &TestUser, password: &str) {
        self.users.add(user.clone(), password).unwrap();
    }

    async fn add_client(
        &self,
        client: &TestClient,
        secret: Option<&str>,
        owner_user_id: Option<&str>,
    ) {
        self.clients
            .add(client.clone(), secret, owner_user_id)
            .unwrap();
    }

    fn make_user(&self, seq: u32) -> TestUser {
        TestUser {
            id: format!("u{seq}"),
            username: format!("user{seq}"),
        }
    }

    fn user_id(&self, user: &TestUser) -> String {
        user.id.clone()
    }

    fn username(&self, user: &TestUser) -> String {
        user.username.clone()
    }

    fn make_client(&self, seq: u32, grant: &str) -> TestClient {
        TestClient {
            id: format!("client-{seq}"),
            grants: vec![grant.to_owned()],
        }
    }
}

impl AuthorizationCodeFixture for Memory {
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<App> {
        &*self.codes
    }

    fn supported_resource(&self) -> Option<String> {
        Some("https://api.example.com/".to_owned())
    }
}

impl DeviceAuthorizationFixture for Memory {
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<App> {
        &*self.devices
    }
}
