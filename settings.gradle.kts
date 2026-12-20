import com.android.build.api.dsl.SettingsExtension

pluginManagement {
    repositories {
        // Avoid Maven Central throttling on shared GitHub Actions runners; keep plugin markers on the portal.
        if (System.getenv("GITHUB_ACTIONS") == "true") {
            google()
            maven {
                name = "MavenCentralGoogleMirror"
                url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
                content {
                    excludeModuleByRegex(".*", ".*\\.gradle\\.plugin")
                }
            }
        }
        gradlePluginPortal()
        if (System.getenv("GITHUB_ACTIONS") != "true") {
            google()
        }
        mavenCentral()
    }
}

@Suppress("UnstableApiUsage")
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        if (System.getenv("GITHUB_ACTIONS") == "true") {
            maven {
                name = "MavenCentralGoogleMirror"
                url = uri("https://maven-central.storage-download.googleapis.com/maven2/")
            }
        }
        mavenCentral()
    }
}

plugins {
    id("com.android.settings") version "8.13.0"
}

rootProject.name = "amneziawg-android"

include(":tunnel")
include(":ui")

configure<SettingsExtension> {
    buildToolsVersion = "36.0.0"
    compileSdk = 36
    minSdk = 24
    ndkVersion = "26.1.10909125"
}
