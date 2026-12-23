description = "The udibo-oauth2 command line: signing keys and a development identity provider"

plugins { application }

dependencies {
    implementation(project(":core"))
    // The seeded users, clients and tokens live in the testing kit's memory stores.
    implementation(project(":testing"))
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
