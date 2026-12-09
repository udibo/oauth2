description = "Identity for udibo-oauth2: accounts, sessions, lockout, rate limits, one-time codes and MFA"

dependencies {
    api(project(":core"))
    // Argon2, scrypt and bcrypt for imported password hashes; the JDK has none of them.
    implementation(libs.bcprov)
    testImplementation(libs.jackson.core)
    testImplementation(libs.snakeyaml.engine)
}

// Behaviour that needs the Memory stores is tested in the testing project, so identity's coverage
// counts that run too.
val testingCoverage = project(":testing").layout.buildDirectory.file("jacoco/test.exec")
tasks.named<JacocoReport>("jacocoTestReport") {
    dependsOn(":testing:test")
    executionData(testingCoverage)
}

tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
    dependsOn(":testing:test")
    executionData(testingCoverage)
    violationRules {
        rule {
            limit { counter = "LINE"; minimum = "0.90".toBigDecimal() }
            limit { counter = "BRANCH"; minimum = "0.85".toBigDecimal() }
        }
    }
}
