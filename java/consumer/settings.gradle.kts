// A build that uses udibo-oauth2 the way an application would: as published artifacts from a
// Maven repository, here the locally staged ones. Run from java/:
//   ./gradlew -p build-deps/http-error/java publishAllPublicationsToStagingRepository
//   ./gradlew publishAllPublicationsToStagingRepository
//   ./gradlew -p consumer run
rootProject.name = "udibo-oauth2-consumer"
