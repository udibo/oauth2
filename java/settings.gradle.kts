rootProject.name = "udibo-oauth2-java"

// udibo-http-error is consumed from a pinned revision of udibo/http-error until it is
// released: scripts/fetch-http-error.sh checks out the revision in http-error.revision
// into build-deps/http-error, and Gradle substitutes it for com.udibo:udibo-http-error.
val httpError = file("build-deps/http-error/java")
require(httpError.resolve("settings.gradle.kts").isFile) {
    "Run scripts/fetch-http-error.sh first: build-deps/http-error is missing"
}
includeBuild(httpError)

// Published artifacts (project directory -> artifact id is set in each build file).
include("core", "identity", "servlet", "spring-boot-starter", "testing", "cli", "bom")
// Internal projects, never published.
include("conformance", "examples", "docs", "fuzz")
