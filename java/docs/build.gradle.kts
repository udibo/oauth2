// Internal project, never published. See udibo/oauth2#724.
description = "Compiles every Java code block in the guides"

// CodeBlocksTest compiles each block against this classpath.
dependencies {
    testImplementation(project(":core"))
    testImplementation(project(":identity"))
    testImplementation(project(":servlet"))
    testImplementation(project(":testing"))
    testImplementation(project(":spring-boot-starter"))
    testImplementation(platform(libs.spring.boot.dependencies))
    testImplementation(libs.spring.boot.starter.webmvc)
    testImplementation(libs.servlet.api)
}

tasks.named<Test>("test") {
    val compileClasspath = sourceSets["test"].compileClasspath
    inputs.files(compileClasspath)
    jvmArgumentProviders.add(CommandLineArgumentProvider {
        listOf("-Ddocs.classpath=" + compileClasspath.asPath)
    })
    inputs.files(fileTree("..") {
        include("README.md", "docs/**/*.md")
        exclude("**/build/**")
    })
    inputs.files(fileTree("../../docs") { include("**/*.md") })
}
