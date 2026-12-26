// Run with ./gradlew -I scripts/harness-classpath.init.gradle.kts :conformance:installDist --no-configuration-cache
gradle.beforeProject {
    if (this == rootProject) {
        buildscript.configurations.named("classpath") {
            incoming.afterResolve {
                val modules = resolutionResult.allComponents.mapNotNull { it.moduleVersion }
                check(modules.any { it.name == "gradle-errorprone-plugin" }) {
                    "Harness builds must keep Error Prone"
                }
                val formatting = modules.filter { it.group.startsWith("com.diffplug.") }
                check(formatting.isEmpty()) { "Harness resolved formatting dependencies: $formatting" }
            }
        }
    }
}
