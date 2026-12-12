pluginManagement {
    repositories {
        google()
        // Google's mirror of Maven Central is tried before Maven Central itself, which
        // answers shared CI runners with HTTP 429 (reported as a missing plugin).
        maven("https://maven-central.storage-download.googleapis.com/maven2") {
            name = "MavenCentralGoogleMirror"
        }
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        // Same mirror as above; Maven Central stays as the fallback.
        maven("https://maven-central.storage-download.googleapis.com/maven2") {
            name = "MavenCentralGoogleMirror"
        }
        mavenCentral()
    }
}

rootProject.name = "NekoKEM-Android"
include(":app")
