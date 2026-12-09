description = "Spring Boot auto-configuration and Spring Security integration for udibo-oauth2"

dependencies {
    api(project(":core"))
    api(project(":servlet"))
    // Spring Boot's own BOM keeps the Spring versions consistent with the Boot release.
    implementation(platform(libs.spring.boot.dependencies))
    api(libs.spring.boot.autoconfigure)
    api(libs.spring.security.config)
    api(libs.spring.security.web)
    compileOnlyApi(libs.servlet.api)

    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation(libs.spring.boot.test)
    testImplementation(libs.spring.test)
    testImplementation(libs.servlet.api)
    testImplementation(project(":testing"))
}

// Spring is used from the class path, so the starter is an automatic module with a stable name.
tasks.named<Jar>("jar") {
    manifest { attributes("Automatic-Module-Name" to "com.udibo.oauth2.spring") }
}

tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
    violationRules {
        rule {
            limit { counter = "LINE"; minimum = "0.90".toBigDecimal() }
            limit { counter = "BRANCH"; minimum = "0.85".toBigDecimal() }
        }
    }
}
