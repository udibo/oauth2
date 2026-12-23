// Internal project, never published. See udibo/oauth2#724.
plugins { application }

dependencies {
    implementation(project(":core"))
    implementation(project(":identity"))
    implementation(project(":testing"))
    implementation(project(":servlet"))
    // The server harness serves the servlet adapter from an embedded Tomcat (version from the catalog).
    implementation(platform(libs.spring.boot.dependencies))
    implementation(libs.tomcat.embed.core)
}

application { mainClass = "com.udibo.oauth2.conformance.ClientHarness" }

// A second launcher for the server harness: bin/server-harness next to bin/conformance.
val serverStartScripts by tasks.registering(CreateStartScripts::class) {
    mainClass = "com.udibo.oauth2.conformance.ServerHarness"
    applicationName = "server-harness"
    outputDir = layout.buildDirectory.dir("server-scripts").get().asFile
    classpath = tasks.named<CreateStartScripts>("startScripts").get().classpath
}

// And one for the identity harness: bin/identity-harness.
val identityStartScripts by tasks.registering(CreateStartScripts::class) {
    mainClass = "com.udibo.oauth2.conformance.IdentityHarness"
    applicationName = "identity-harness"
    outputDir = layout.buildDirectory.dir("identity-scripts").get().asFile
    classpath = tasks.named<CreateStartScripts>("startScripts").get().classpath
}

// And one for the BFF harness: bin/bff-harness.
val bffStartScripts by tasks.registering(CreateStartScripts::class) {
    mainClass = "com.udibo.oauth2.conformance.BffHarness"
    applicationName = "bff-harness"
    outputDir = layout.buildDirectory.dir("bff-scripts").get().asFile
    classpath = tasks.named<CreateStartScripts>("startScripts").get().classpath
}

distributions {
    main {
        contents {
            from(serverStartScripts) { into("bin") }
            from(identityStartScripts) { into("bin") }
            from(bffStartScripts) { into("bin") }
        }
    }
}
