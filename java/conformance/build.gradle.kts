// Internal project, never published. See udibo/oauth2#724.
plugins { application }

dependencies {
    implementation(project(":core"))
    implementation(project(":testing"))
    implementation(project(":servlet"))
    // The server harness serves the servlet adapter from an embedded Tomcat (version from Boot's BOM).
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

distributions { main { contents { from(serverStartScripts) { into("bin") } } } }
