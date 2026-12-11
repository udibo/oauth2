# Changelog

Releases of the `com.udibo:udibo-oauth2*` artifacts are tagged `java/vX.Y.Z`
and share one version (import `com.udibo:udibo-oauth2-bom`). Until 1.0, a
minor release may change the API; every breaking change is listed here. The
release workflow adds each section from the Conventional Commits that change a
published file; a section written by hand in a pull request, with the version
in `gradle.properties` bumped to match, is released as written.

## 0.1.0

- First version: the resource server, client, authorization server, identity
  service, backend-for-frontend, Servlet filter, Spring Boot starter, testing
  kit and CLI, passing every shared conformance suite.
