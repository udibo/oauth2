description = "The udibo-oauth2 command line: signing key generation and rotation"

plugins { application }

dependencies {
    implementation(project(":core"))
}

application {
    mainModule = "com.udibo.oauth2.cli"
    mainClass = "com.udibo.oauth2.cli.Cli"
    applicationName = "udibo-oauth2"
}

tasks.named<Jar>("jar") { manifest { attributes("Main-Class" to "com.udibo.oauth2.cli.Cli") } }

// `udibo-oauth2 --version` reads the project version from this resource.
tasks.named<ProcessResources>("processResources") {
    val version = project.version.toString()
    inputs.property("version", version)
    filesMatching("**/version.properties") { expand("version" to version) }
}

tasks.named<JacocoCoverageVerification>("jacocoTestCoverageVerification") {
    violationRules {
        rule {
            limit { counter = "LINE"; minimum = "0.90".toBigDecimal() }
            limit { counter = "BRANCH"; minimum = "0.85".toBigDecimal() }
        }
    }
}
