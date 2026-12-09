description = "OAuth 2.0 testing kit: store contract suites as JUnit test interfaces"

dependencies {
    api(project(":core"))
    api(project(":identity"))
    // The contract suites are JUnit test interfaces, so JUnit's API is part of this artifact's API.
    api(platform(libs.junit.bom))
    api(libs.junit.jupiter.api)
    testImplementation(libs.snakeyaml.engine)
    // An independent WebAuthn verifier: the passkey tests check their software authenticator against it.
    testImplementation(libs.webauthn4j.core)
}

tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
    violationRules {
        rule {
            limit { counter = "LINE"; minimum = "0.90".toBigDecimal() }
            limit { counter = "BRANCH"; minimum = "0.85".toBigDecimal() }
        }
    }
}
