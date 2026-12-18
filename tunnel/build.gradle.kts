@file:Suppress("UnstableApiUsage")

import java.io.File
import org.gradle.api.tasks.Exec
import org.gradle.api.tasks.testing.Test
import org.gradle.api.tasks.testing.logging.TestLogEvent

plugins {
    alias(libs.plugins.android.library)
}

val pkg: String = providers.gradleProperty("amneziawgPackageName").get()
val rustJniLibs = layout.buildDirectory.dir("generated/rust-jniLibs")
val hostRustLibraryName = System.mapLibraryName("awg_rust")
val hostRustLibrary = file("rust/target/release/$hostRustLibraryName")

val buildRustAndroid by tasks.registering(Exec::class) {
    group = "build"
    description = "Builds the awgtun userspace engine for Android ABIs."
    val output = rustJniLibs.get().asFile
    workingDir(file("rust"))
    commandLine(
        "cargo", "ndk",
        "-t", "arm64-v8a",
        "-t", "armeabi-v7a",
        "-t", "x86",
        "-t", "x86_64",
        "-o", output.absolutePath,
        "build", "--manifest-path", file("rust/Cargo.toml").absolutePath, "--release"
    )
    inputs.files(
        fileTree("rust/src"),
        fileTree("rust/proto"),
        file("rust/Cargo.toml"),
        fileTree("rust/.cargo"),
        fileTree("rust") { include("Cargo.lock") }
    )
    outputs.files(
        output.resolve("arm64-v8a/libawg_rust.so"),
        output.resolve("armeabi-v7a/libawg_rust.so"),
        output.resolve("x86/libawg_rust.so"),
        output.resolve("x86_64/libawg_rust.so")
    )
    doFirst { output.mkdirs() }
}

val buildRustHostForTests by tasks.registering(Exec::class) {
    group = "verification"
    description = "Builds the host JNI library used by tunnel JVM tests."
    workingDir(file("rust"))
    commandLine("cargo", "build", "--manifest-path", file("rust/Cargo.toml").absolutePath, "--release")
    inputs.files(
        fileTree("rust/src"),
        fileTree("rust/proto"),
        file("rust/Cargo.toml"),
        fileTree("rust/.cargo"),
        fileTree("rust") { include("Cargo.lock") }
    )
    outputs.file(hostRustLibrary)
}

tasks.withType<Test>().configureEach {
    dependsOn(buildRustHostForTests)
    val nativeLibraryPath = listOfNotNull(
        file("rust/target/release").absolutePath,
        System.getProperty("java.library.path")
    ).joinToString(File.pathSeparator)
    systemProperty("java.library.path", nativeLibraryPath)
}
val cmakeAndroidPackageName: String = providers.environmentVariable("ANDROID_PACKAGE_NAME").getOrElse(pkg)

android {
    sourceSets.getByName("main").jniLibs.srcDir(rustJniLibs)
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    namespace = "${pkg}.tunnel"
    externalNativeBuild {
        cmake {
            path("tools/CMakeLists.txt")
        }
    }
    testOptions.unitTests.all {
        it.testLogging { events(TestLogEvent.PASSED, TestLogEvent.SKIPPED, TestLogEvent.FAILED) }
    }
    buildTypes {
        all {
            externalNativeBuild {
                cmake {
                    targets("libwg.so", "libwg-quick.so")
                    arguments("-DGRADLE_USER_HOME=${project.gradle.gradleUserHomeDir}")
                }
            }
        }
        release {
            externalNativeBuild {
                cmake {
                    arguments("-DANDROID_PACKAGE_NAME=${cmakeAndroidPackageName}")
                }
            }
        }
        debug {
            externalNativeBuild {
                cmake {
                    arguments("-DANDROID_PACKAGE_NAME=${cmakeAndroidPackageName}.debug")
                }
            }
        }
    }
    lint {
        disable += "LongLogTag"
        disable += "NewApi"
    }
}

tasks.named("preBuild").configure {
    dependsOn(buildRustAndroid)
}

dependencies {
    implementation(libs.androidx.annotation)
    implementation(libs.androidx.collection)
    compileOnly(libs.jsr305)
    testImplementation(libs.junit)
}
