description = "OAuth 2.0 and OpenID Connect: models, client, resource server and authorization server"

dependencies {
    api(libs.udibo.http.error)
    implementation(libs.jackson.core)
    testImplementation(libs.snakeyaml.engine)
    // A test-only oracle: tokens and thumbprints the library makes must agree with Nimbus.
    testImplementation(libs.nimbus.jose.jwt)
}

// The grants are exercised end to end against the Memory stores in the testing project's tests,
// so core's coverage counts that run too.
val testingCoverage = project(":testing").layout.buildDirectory.file("jacoco/test.exec")

tasks.named<JacocoReport>("jacocoTestReport") {
    dependsOn(":testing:test")
    executionData(testingCoverage)
}

// The floor rises as code lands; it applies only once the project has classes.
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
