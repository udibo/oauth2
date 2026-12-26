# Java agent instructions

This directory is the Java port of `@udibo/oauth2`: a Gradle multi-project build
whose artifacts (groupId `com.udibo`) keep the TypeScript package's protocol
behavior and concept names with an idiomatic Java API. The repository root's
`AGENTS.md` covers the layout. Run every command from `java/` with JDK 21 or
later.

| Project | Artifact | Holds |
| --- | --- | --- |
| `core` | `udibo-oauth2` (module `com.udibo.oauth2`) | Models, errors, values, crypto and JOSE, HTTP values and transport, direct client, resource server, authorization server |
| `identity` | `udibo-oauth2-identity` | Identity, sessions, MFA, passkeys, external sign-in, password migration, BFF |
| `servlet` | `udibo-oauth2-servlet` | Jakarta Servlet adapters |
| `spring-boot-starter` | `udibo-oauth2-spring-boot-starter` | Spring Boot 4 auto-configuration and Spring Security integration |
| `testing` | `udibo-oauth2-testing` | Contract kit (JUnit test interfaces), `Memory*` stores, `ManualClock`, test issuer |
| `cli` | `udibo-oauth2-cli` | The `udibo-oauth2` executable JAR |
| `conformance`, `examples`, `docs` | not published | Conformance harnesses, tested examples, guides |

Read root [`PORTING.md`](../PORTING.md), then [`PORTING.md`](PORTING.md), before
changing public API. [`EXPORTS.md`](EXPORTS.md) maps each TypeScript export to
Java; regenerate it with `node scripts/export-map.ts` after adding a mapping to
that script. The plan and the order of work are on
[#724](https://github.com/udibo/oauth2/issues/724).

## Gates

CI (`.github/workflows/java.yml`) runs these on JDK 21 and 25:

- `./gradlew build spotlessCheck`: Error Prone, NullAway (JSpecify mode),
  `-Xlint:all -Werror`, tests, JaCoCo floors and Javadoc with doclint.
- The clean-consumer check: stage udibo-http-error and every udibo-oauth2
  artifact to local Maven layouts, then `./gradlew -p consumer run` builds a
  small JPMS application from them (`consumer/settings.gradle.kts` has the
  commands). Nothing is uploaded anywhere.
- `node scripts/export-map.ts --check`.
- `java scripts/ReleaseAge.java . */` and OSV-Scanner over every lockfile.
- `scripts/ReleaseTest.java` (compiled with `javac`, then run) checks the release planner,
  and that the agent skill (`skills/udibo-oauth2-java/SKILL.md`) pins the version in
  `gradle.properties` and links only files that exist; the release moves its pins.

`./gradlew spotlessApply` formats the code (google-java-format).

## Rules

- Java 21 is the minimum (`options.release = 21`). For ML-DSA, use JDK 24 or later
  or a JDK 21 build that includes ML-DSA.
- Every version is pinned in `gradle/libs.versions.toml`, with dependency
  locking and verification on. After changing a version, run
  `./gradlew resolveAndLockAll --write-locks --write-verification-metadata sha256 build spotlessCheck`
  and commit the lockfiles and `gradle/verification-metadata.xml`. After an
  Error Prone plugin change, refresh `harness-buildscript.lockfile` with
  `./gradlew :conformance:installDist --write-locks`. Check the harness alone
  with `./gradlew -I scripts/harness-classpath.init.gradle.kts :conformance:installDist --no-configuration-cache`.
  Never take a release younger than three days.
- Secrets are `Secret` (root `PORTING.md` rule 14): never a raw `String` in a
  record, a log line, an exception message or `toString()`.
- Store, hook and policy interfaces declare `throws Exception`; the library
  converts at the boundary and inspects only the caught exception, never its
  cause (rule 8).
- No `synchronized` around I/O (use `ReentrantLock`), no threads or pools
  started by the library; `InterruptedException` is cancellation, never an
  error response.
- Commits use Conventional Commits. A Java-only change touches no file the
  TypeScript package publishes, so `feat` and `fix` release only Java; use
  `chore`, `test`, `ci` or `docs` for anything that would otherwise release
  TypeScript. Shared files (`spec/`, `conformance/`, root `PORTING.md`, root
  `docs/`) change only in their own PR.
- Releases are automatic: `scripts/Release.java` picks the version from the
  Conventional Commits on `main` that change a published file (`feat` minor;
  `fix`, `perf`, `revert` and `chore(deps)` patch; breaking minor before 1.0),
  and `.github/workflows/java-release.yml` commits, tags and publishes it to
  Maven Central. A version bumped by hand in `gradle.properties`, with its
  `CHANGELOG.md` section, is released as written. Never publish by hand or
  push a `java/v*` tag without an explicit request from the founder; the
  workflow stays off behind `JAVA_RELEASE_ENABLED`.
- Docs and examples lead with the resource server, then the client, then the
  authorization server, and never explain running the library multi-tenant as
  a service.
