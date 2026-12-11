plugins { application }

repositories {
    maven { url = uri(layout.projectDirectory.dir("../build/staging-deploy")) }
    // udibo-http-error is staged from its pinned revision until it is released.
    maven { url = uri(layout.projectDirectory.dir("../build-deps/http-error/java/build/staging-deploy")) }
    mavenCentral()
}

// The version java/gradle.properties names, which the staged artifacts carry.
val oauth2Version: String =
    providers.gradleProperty("oauth2Version").orNull
        ?: Regex("(?m)^version=(\\S+)").find(file("../gradle.properties").readText())!!.groupValues[1]

dependencies {
    // The BOM sets the version, as an application would use it.
    implementation(platform("com.udibo:udibo-oauth2-bom:$oauth2Version"))
    implementation("com.udibo:udibo-oauth2")
}

tasks.withType<JavaCompile>().configureEach { options.release = 21 }

application {
    mainModule = "com.example.consumer"
    mainClass = "com.example.consumer.Main"
}
