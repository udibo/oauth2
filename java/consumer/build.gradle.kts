plugins { application }

repositories {
    maven { url = uri(layout.projectDirectory.dir("../build/staging-deploy")) }
    // udibo-http-error is staged from its pinned revision until it is released.
    maven { url = uri(layout.projectDirectory.dir("../build-deps/http-error/java/build/staging-deploy")) }
    mavenCentral()
}

dependencies {
    implementation("com.udibo:udibo-oauth2:" + providers.gradleProperty("oauth2Version").getOrElse("0.1.0-SNAPSHOT"))
}

tasks.withType<JavaCompile>().configureEach { options.release = 21 }

application {
    mainModule = "com.example.consumer"
    mainClass = "com.example.consumer.Main"
}
