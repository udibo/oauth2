//! In-memory implementations of the servers' storage traits,
//! for tests and examples. Everything lives in the process and dies with it.

mod authorization_code;
mod client;
mod context;
mod device_authorization;
mod token;
mod user;

use std::borrow::Cow;
use std::sync::{Mutex, MutexGuard, PoisonError};

use udibo_oauth2::error::{ErrorCode, OAuth2Error};

pub use authorization_code::MemoryAuthorizationCodeService;
pub use client::MemoryClientService;
pub use context::MemoryContext;
pub use device_authorization::{
    DEFAULT_DEVICE_INTERVAL, DEFAULT_DEVICE_LIFETIME, MemoryDeviceAuthorizationService,
};
pub use token::MemoryTokenStore;
pub use user::{MemoryUserService, MemoryUserShape};

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn refused(description: impl Into<Cow<'static, str>>) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::Server, description)
}
