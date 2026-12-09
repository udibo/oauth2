// Internal project, never published. See udibo/oauth2#724.
description = "Runnable examples for udibo-oauth2"

dependencies {
    implementation(project(":spring-boot-starter"))
    implementation(platform(libs.spring.boot.dependencies))
    implementation(libs.spring.boot.starter.webmvc)

    testImplementation(platform(libs.spring.boot.dependencies))
}

// `./gradlew :examples:runApiService` starts the api-service example.
tasks.register<JavaExec>("runApiService") {
    group = "application"
    description = "Runs the api-service example"
    classpath = sourceSets["main"].runtimeClasspath
    mainClass = "com.udibo.oauth2.examples.apiservice.ApiService"
}
