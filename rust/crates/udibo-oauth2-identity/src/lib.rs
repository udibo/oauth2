//! Sign-in, multi-factor authentication, passkeys, external identity providers
//! and account migration on top of [`udibo_oauth2`]'s authorization server.
//!
//! Identity always uses the `aws-lc-rs` crypto backend; enable `fips` for its
//! FIPS 140-3 validated module.
#![cfg_attr(docsrs, feature(doc_cfg))]

use udibo_oauth2 as _;
