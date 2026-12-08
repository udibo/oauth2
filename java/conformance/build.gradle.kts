// Internal project, never published. See udibo/oauth2#724.
plugins { application }

dependencies { implementation(project(":core")) }

application { mainClass = "com.udibo.oauth2.conformance.ClientHarness" }
