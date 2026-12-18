description = "OAuth 2.0 resource server filter and authorization server for Jakarta Servlet"

dependencies {
    api(project(":core"))
    // The container provides the Servlet API; applications compile against it already.
    compileOnlyApi(libs.servlet.api)
    // IdentityServlet serves the identity routes; applications that use it depend on identity.
    compileOnlyApi(project(":identity"))
    testImplementation(libs.servlet.api)
    testImplementation(project(":testing"))
}

tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
    violationRules {
        rule {
            limit { counter = "LINE"; minimum = "0.90".toBigDecimal() }
            limit { counter = "BRANCH"; minimum = "0.85".toBigDecimal() }
        }
    }
}
