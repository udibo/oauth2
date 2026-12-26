import net.ltgt.gradle.errorprone.CheckSeverity
import net.ltgt.gradle.errorprone.errorprone

buildscript {
    configurations.classpath { resolutionStrategy.activateDependencyLocking() }
    // Seven conformance jobs install only the harness. They need Error Prone, but never format code.
    if (gradle.startParameter.taskNames == listOf(":conformance:installDist")) {
        dependencyLocking { lockFile.set(file("harness-buildscript.lockfile")) }
    } else {
        val plugin = libs.plugins.spotless.get()
        dependencies.classpath("${plugin.pluginId}:${plugin.pluginId}.gradle.plugin:${plugin.version}")
    }
}

plugins {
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

// The BOM: a java-platform that pins every published artifact to one version.
val bom = "bom" to "udibo-oauth2-bom"

// Publishes a project as `artifact` with the POM Central requires (name, description, URL,
// license, developers, SCM) to the local staging repository, signed when a release workflow
// supplies a key. `component` is "java" for a library and "javaPlatform" for the BOM.
fun Project.udiboPublishing(artifact: String, component: String) {
    apply(plugin = "maven-publish")
    apply(plugin = "signing")
    val guide = when (name) {
        "core" -> ""
        "bom" -> "#install"
        "servlet" -> "/guides/protect-an-api#without-spring"
        "spring-boot-starter" -> "/guides/protect-an-api#with-spring-boot"
        "identity" -> "/guides/add-login"
        "testing" -> "/guides/testing"
        "cli" -> "/guides/run-a-local-identity-provider"
        else -> error("Missing Java guide for $artifact")
    }
    val publishing = extensions.getByType<PublishingExtension>()
    publishing.publications.create<MavenPublication>("maven") {
        artifactId = artifact
        from(components[component])
        pom {
            this.name = artifact
            description = provider { project.description }
            url = "https://www.udibo.com/docs/oauth2/java$guide"
            licenses {
                license {
                    this.name = "MIT"
                    url = "https://github.com/udibo/oauth2/blob/main/LICENSE"
                }
            }
            developers {
                developer {
                    id = "udibo"
                    this.name = "Udibo"
                    url = "https://udibo.com"
                }
            }
            scm {
                url = "https://github.com/udibo/oauth2"
                connection = "scm:git:https://github.com/udibo/oauth2.git"
                developerConnection = "scm:git:ssh://git@github.com/udibo/oauth2.git"
            }
            issueManagement {
                system = "GitHub"
                url = "https://github.com/udibo/oauth2/issues"
            }
        }
    }
    // A local Maven layout shared by every artifact: the clean-consumer build reads it, and the
    // java-release workflow zips it for the Central Publisher Portal.
    publishing.repositories.maven {
        this.name = "staging"
        url = uri(rootProject.layout.buildDirectory.dir("staging-deploy"))
    }
    // Signing runs only when a release workflow supplies a key; local and CI builds are unsigned.
    val key = providers.environmentVariable("JAVA_SIGNING_KEY").orNull
    if (key != null) {
        extensions.configure<SigningExtension> {
            useInMemoryPgpKeys(key, providers.environmentVariable("JAVA_SIGNING_PASSWORD").orNull)
            sign(publishing.publications["maven"])
        }
    }
}

allprojects {
    group = "com.udibo"
    // The version comes from gradle.properties, which the Java release workflow bumps.
    repositories { mavenCentral() }
    dependencyLocking { lockAllConfigurations() }
}

if (gradle.startParameter.taskNames != listOf(":conformance:installDist")) {
    apply(plugin = "com.diffplug.spotless")
    extensions.getByName("spotless").withGroovyBuilder {
        "kotlinGradle" { "target"("*.gradle.kts", "*/*.gradle.kts") }
        "java" {
            "googleJavaFormat"(libs.versions.google.java.format.get())
            "target"("*/src/**/*.java", "scripts/**/*.java")
        }
    }
}

project(":bom") {
    apply(plugin = "java-platform")
    udiboPublishing(bom.second, "javaPlatform")
}

subprojects {
    if (name == bom.first) return@subprojects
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
        udiboPublishing(artifact, "java")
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

    // Javadoc code samples live in src/snippets/java as whole classes: the test compile checks
    // them, and javadoc pulls each region in with {@snippet class=... region=...}.
    val snippets = file("src/snippets/java")
    extensions.configure<SourceSetContainer> { named("test") { java.srcDir(snippets) } }

    tasks.withType<Javadoc>().configureEach {
        if (snippets.isDirectory) {
            (options as StandardJavadocDocletOptions).addStringOption("-snippet-path", snippets.path)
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
