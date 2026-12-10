package com.udibo.oauth2.snippets;

import com.udibo.oauth2.RefreshTokenGrantServices;

/** The services the samples' grants need; an application implements them over its stores. */
interface MyServices extends RefreshTokenGrantServices<App, Person> {}
