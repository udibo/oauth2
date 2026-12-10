plugins { application }

repositories {
    maven { url = uri(layout.projectDirectory.dir("../build/staging-deploy")) }
    // udibo-http-error is staged from its pinned revision until it is released.
    maven { url = uri(layout.projectDirectory.dir("../build-deps/http-error/java/build/staging-deploy")) }
    mavenCentral()
}

dependencies {
    // The BOM sets the version, as an application would use it.
    implementation(platform("com.udibo:udibo-oauth2-bom:" + providers.gradleProperty("oauth2Version").getOrElse("0.1.0-SNAPSHOT")))
    implementation("com.udibo:udibo-oauth2")
}

tasks.withType<JavaCompile>().configureEach { options.release = 21 }

application {
    mainModule = "com.example.consumer"
    mainClass = "com.example.consumer.Main"
}
