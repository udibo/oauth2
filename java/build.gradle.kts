import net.ltgt.gradle.errorprone.CheckSeverity
import net.ltgt.gradle.errorprone.errorprone

buildscript {
    configurations.classpath { resolutionStrategy.activateDependencyLocking() }
}

plugins {
    alias(libs.plugins.spotless)
    alias(libs.plugins.errorprone) apply false
}

// Projects published to Maven Central, with their artifact ids. Their builds apply the
// shared library conventions below; conformance, examples and docs are internal.
val published =
    mapOf(
        "core" to "udibo-oauth2",
        "identity" to "udibo-oauth2-identity",
        "servlet" to "udibo-oauth2-servlet",
        "spring-boot-starter" to "udibo-oauth2-spring-boot-starter",
        "testing" to "udibo-oauth2-testing",
        "cli" to "udibo-oauth2-cli",
    )

allprojects {
    group = "com.udibo"
    version = "0.1.0-SNAPSHOT"
    repositories { mavenCentral() }
    dependencyLocking { lockAllConfigurations() }
}

dependencyLocking { lockAllConfigurations() }

spotless {
    kotlinGradle { target("*.gradle.kts", "*/*.gradle.kts") }
    java {
        googleJavaFormat(libs.versions.google.java.format.get())
        target("*/src/**/*.java", "scripts/**/*.java")
    }
}

subprojects {
    apply(plugin = "java-library")
    apply(plugin = "jacoco")
    apply(plugin = "net.ltgt.errorprone")

    val libs = rootProject.extensions.getByType<VersionCatalogsExtension>().named("libs")
    fun lib(name: String) = libs.findLibrary(name).get()

    published[name]?.let { artifact ->
        extensions.configure<BasePluginExtension> { archivesName = artifact }
        extensions.configure<JavaPluginExtension> {
            withSourcesJar()
            withJavadocJar()
        }
    }

    dependencies {
        "api"(lib("jspecify"))
        "testImplementation"(platform(lib("junit-bom")))
        "testImplementation"(lib("junit-jupiter"))
        "testRuntimeOnly"(lib("junit-launcher"))
        "errorprone"(lib("errorprone-core"))
        "errorprone"(lib("nullaway"))
    }

    tasks.withType<JavaCompile>().configureEach {
        options.release = 21
        options.encoding = "UTF-8"
        options.compilerArgs.addAll(listOf("-Xlint:all", "-Werror"))
        options.errorprone {
            disableWarningsInGeneratedCode = true
            check("NullAway", CheckSeverity.ERROR)
            option("NullAway:OnlyNullMarked", "true")
            option("NullAway:JSpecifyMode", "true")
            // Flags external snippets (class=... region=...), which javadoc resolves and checks.
            disable("InvalidSnippet")
        }
    }

    tasks.named<JavaCompile>("compileTestJava") {
        // Tests read the shared vectors with loose, checked-at-runtime JSON.
        options.errorprone.check("NullAway", CheckSeverity.OFF)
    }

    tasks.withType<Javadoc>().configureEach {
        // A project starts with only module-info.java until its first class lands, and
        // javadoc refuses a module with nothing to document.
        onlyIf("the project has classes") {
            (it as Javadoc).source.any {
                it.name != "module-info.java" && it.name != "package-info.java"
            }
        }
        (options as StandardJavadocDocletOptions).apply {
            addBooleanOption("Xdoclint:all", true)
            addBooleanOption("Werror", true)
            encoding = "UTF-8"
        }
    }

    tasks.withType<Test>().configureEach {
        useJUnitPlatform()
        systemProperty(
            "udibo.repository.dir", rootDir.resolve("..").absoluteFile.normalize().path)
    }

    extensions.configure<JacocoPluginExtension> { toolVersion = libs.findVersion("jacoco").get().requiredVersion }

    tasks.named("test") { finalizedBy(tasks.named("jacocoTestReport")) }
    tasks.named("check") { dependsOn(tasks.named("jacocoTestCoverageVerification")) }

    tasks.named<JacocoReport>("jacocoTestReport") {
        dependsOn(tasks.named("test"))
        reports { xml.required = true }
    }

    // `./gradlew resolveAndLockAll --write-locks` refreshes the lockfiles after a version change.
    tasks.register("resolveAndLockAll") {
        notCompatibleWithConfigurationCache("resolves every configuration at execution time")
        doFirst { require(gradle.startParameter.isWriteDependencyLocks) { "run with --write-locks" } }
        doLast { configurations.filter { it.isCanBeResolved }.forEach { it.resolve() } }
    }
}

tasks.register("resolveAndLockAll") {
    notCompatibleWithConfigurationCache("resolves every configuration at execution time")
    doFirst { require(gradle.startParameter.isWriteDependencyLocks) { "run with --write-locks" } }
    doLast { configurations.filter { it.isCanBeResolved }.forEach { it.resolve() } }
}
