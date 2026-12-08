description = "OAuth 2.0 and OpenID Connect: models, client, resource server and authorization server"

dependencies {
    api(libs.udibo.http.error)
    implementation(libs.jackson.core)
    testImplementation(libs.snakeyaml.engine)
    // A test-only oracle: tokens and thumbprints the library makes must agree with Nimbus.
    testImplementation(libs.nimbus.jose.jwt)
}

// The floor rises as code lands; it applies only once the project has classes.
tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
    violationRules {
        rule {
            limit { counter = "LINE"; minimum = "0.90".toBigDecimal() }
            limit { counter = "BRANCH"; minimum = "0.85".toBigDecimal() }
        }
    }
}
