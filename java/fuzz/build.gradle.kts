// Internal project, never published. See udibo/oauth2#752.
description = "Jazzer fuzz targets for the parsers that read untrusted input"

// The Jazzer driver: only the fuzz tasks put it on a classpath.
val jazzer: Configuration by configurations.creating

dependencies {
    implementation(project(":core"))
    implementation(project(":identity"))
    jazzer(libs.jazzer)
}

// The targets, each a class with `public static void fuzzerTestOneInput(byte[])`, named as the
// Rust fuzz targets are. SeedCorpus.TARGETS lists the same ones, and FuzzSeedsTest runs them all.
val targets =
    mapOf(
        "basic_auth" to "com.udibo.oauth2.BasicAuthFuzz",
        "dpop" to "com.udibo.oauth2.DpopFuzz",
        "form" to "com.udibo.oauth2.FormFuzz",
        "jwt" to "com.udibo.oauth2.JwtFuzz",
        "passkey" to "com.udibo.oauth2.identity.PasskeyFuzz",
        "phc" to "com.udibo.oauth2.identity.PhcFuzz",
        "redirect_uri" to "com.udibo.oauth2.RedirectUriFuzz",
        "scope" to "com.udibo.oauth2.ScopeFuzz",
    )

val fuzzDir = layout.buildDirectory.dir("fuzz")

// Writes build/fuzz/corpus/<target>/ from the shared vectors, as rust/fuzz/seed.ts does.
val seedCorpus =
    tasks.register<JavaExec>("seedCorpus") {
        group = "verification"
        description = "Seeds each fuzz target's corpus from conformance/vectors"
        classpath = sourceSets["main"].runtimeClasspath
        mainClass = "com.udibo.oauth2.fuzz.SeedCorpus"
        args(rootDir.resolve("../conformance/vectors").path, fuzzDir.get().dir("corpus").asFile.path)
    }

// `./gradlew :fuzz:fuzz -PfuzzSeconds=600` runs every target for that long (default 30).
val fuzzAll =
    tasks.register("fuzz") {
        group = "verification"
        description = "Runs every Jazzer fuzz target"
    }
targets.forEach { (name, target) ->
    val task =
        tasks.register<JavaExec>("fuzz_$name") {
            group = "verification"
            description = "Fuzzes $target"
            dependsOn(seedCorpus)
            mustRunAfter(seedCorpus)
            classpath = sourceSets["main"].runtimeClasspath + jazzer
            mainClass = "com.code_intelligence.jazzer.Jazzer"
            val seconds = providers.gradleProperty("fuzzSeconds").getOrElse("30")
            val corpus = fuzzDir.get().dir("corpus/$name").asFile
            val artifacts = fuzzDir.get().dir("artifacts/$name").asFile
            doFirst { artifacts.mkdirs() }
            args(
                "--target_class=$target",
                "--instrumentation_includes=com.udibo.**",
                "--reproducer_path=${artifacts.path}",
                "-max_total_time=$seconds",
                "-rss_limit_mb=2048",
                "-artifact_prefix=${artifacts.path}/",
                corpus.path,
            )
        }
    fuzzAll.configure { dependsOn(task) }
}

// Every target runs over the seeds in CI's normal test run (FuzzSeedsTest), so a vector that
// crashes a target fails the build without Jazzer.
tasks.named<Test>("test") {
    inputs.dir(rootDir.resolve("../conformance/vectors"))
}
