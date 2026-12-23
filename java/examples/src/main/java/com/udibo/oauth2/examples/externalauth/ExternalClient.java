package com.udibo.oauth2.examples.externalauth;

import com.udibo.oauth2.Client;

/**
 * The client a token was issued to, as the identity provider names it.
 *
 * @param id the client id
 */
public record ExternalClient(String id) implements Client {}
