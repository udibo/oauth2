/**
 * Store contract suites ({@code conformance/contracts/}). Each suite is a JUnit test interface: a
 * test class implements it, supplies fresh stores, and inherits one test per shared case, its
 * display name tagged {@code [contract:<id>]}. Race cases run their callers on virtual threads.
 */
@NullMarked
package com.udibo.oauth2.testing.contract;

import org.jspecify.annotations.NullMarked;
