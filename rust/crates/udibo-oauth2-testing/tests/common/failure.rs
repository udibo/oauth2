use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};

use futures_executor::block_on;

pub(crate) fn failure<Fut: Future<Output = ()>>(case: Fut) -> String {
    let Err(payload) = catch_unwind(AssertUnwindSafe(|| block_on(case))) else {
        return String::new();
    };
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|message| (*message).to_owned())
        })
        .unwrap_or_default()
}
