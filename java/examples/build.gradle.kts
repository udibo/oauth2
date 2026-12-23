// Internal project, never published. See udibo/oauth2#724.
description = "Runnable examples for udibo-oauth2"

dependencies {
    implementation(project(":spring-boot-starter"))
    implementation(project(":identity"))
    // The in-memory stores the own-auth example runs on; a real app implements them over a database.
    implementation(project(":testing"))
    implementation(platform(libs.spring.boot.dependencies))
    implementation(libs.spring.boot.starter.webmvc)
    implementation(libs.tomcat.embed.core)
    implementation(libs.tomcat.embed.el)
    implementation(libs.tomcat.embed.websocket)

    testImplementation(platform(libs.spring.boot.dependencies))
}

// `./gradlew :examples:runApiService` starts the api-service example.
tasks.register<JavaExec>("runApiService") {
    group = "application"
    description = "Runs the api-service example"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass = "com.udibo.oauth2.examples.apiservice.ApiService"
}

// `./gradlew :examples:runAppWithOwnAuth` starts the app-with-own-auth example.
tasks.register<JavaExec>("runAppWithOwnAuth") {
    group = "application"
    description = "Runs the app-with-own-auth example"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass = "com.udibo.oauth2.examples.ownauth.OwnAuthApp"
}

// Spring binds @RequestParam and @PathVariable by parameter name.
tasks.withType<JavaCompile>().configureEach { options.compilerArgs.add("-parameters") }

// `./gradlew :examples:runAppWithExternalAuth` starts the app-with-external-auth example.
tasks.register<JavaExec>("runAppWithExternalAuth") {
    group = "application"
    description = "Runs the app-with-external-auth example"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass = "com.udibo.oauth2.examples.externalauth.ExternalAuthApp"
}
