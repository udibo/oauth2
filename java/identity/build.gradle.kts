description = "Identity for udibo-oauth2: accounts, sessions, lockout, rate limits, one-time codes and MFA"

dependencies {
    api(project(":core"))
    // Argon2, scrypt and bcrypt for imported password hashes; the JDK has none of them.
    implementation(libs.bcprov)
    testImplementation(libs.jackson.core)
    testImplementation(libs.snakeyaml.engine)
}

tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
    violationRules {
        rule {
            limit { counter = "LINE"; minimum = "0.90".toBigDecimal() }
            limit { counter = "BRANCH"; minimum = "0.85".toBigDecimal() }
        }
    }
}
