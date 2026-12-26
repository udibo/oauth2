/**
 * External-provider (social sign-in) connectors: a storage-free flow that turns "Sign in with
 * Google, Microsoft, GitHub or any OpenID Connect provider" into a verified, normalized {@link
 * com.udibo.oauth2.identity.external.ExternalProfile}.
 *
 * <p>The library stores nothing: the caller keeps the {@link
 * com.udibo.oauth2.identity.external.ExternalAuthTransient} between {@link
 * com.udibo.oauth2.identity.external.ExternalAuthFlow#start} and {@link
 * com.udibo.oauth2.identity.external.ExternalAuthFlow#finish}, and decides what the profile means
 * (create a user, link an account, refuse). Key identities by {@code (provider, subject)} in your
 * own storage.
 */
@NullMarked
package com.udibo.oauth2.identity.external;

import org.jspecify.annotations.NullMarked;
