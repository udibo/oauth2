//! Helpers for testing services built on [`udibo_oauth2_identity`].

use std::sync::Arc;

use udibo_oauth2_identity::service::Sleep;

/// A [`Sleep`] that returns at once, so tests do not wait out the
/// identity service's failed-sign-in floor.
///
/// Never pass it in production: it turns the floor off, and a failed
/// sign-in then answers measurably faster than a successful one.
///
/// ```
/// let sleep = udibo_oauth2_testing::identity::instant_sleep();
/// futures_executor::block_on(sleep(std::time::Duration::from_secs(60)));
/// ```
pub fn instant_sleep() -> Sleep {
    Arc::new(|_| Box::pin(async {}))
}
