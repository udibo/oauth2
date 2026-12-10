description = "Bill of materials: one version for every udibo-oauth2 artifact"

// Every published library, at this build's version. Applications import it with
// `implementation(platform("com.udibo:udibo-oauth2-bom:<version>"))` and leave the versions off.
dependencies {
    constraints {
        listOf("core", "identity", "servlet", "spring-boot-starter", "testing", "cli").forEach {
            api(project(":$it"))
        }
    }
}
