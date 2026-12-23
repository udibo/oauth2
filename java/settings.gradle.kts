rootProject.name = "udibo-oauth2-java"

// Published artifacts (project directory -> artifact id is set in each build file).
include("core", "identity", "servlet", "spring-boot-starter", "testing", "cli", "bom")
// Internal projects, never published.
include("conformance", "examples", "docs", "fuzz")
