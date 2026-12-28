@file:Suppress("UnstableApiUsage")

import java.io.File
import com.google.protobuf.gradle.*
import org.gradle.api.file.SourceDirectorySet
import org.gradle.api.plugins.ExtensionAware
import org.gradle.api.tasks.Exec
import org.gradle.api.tasks.testing.Test
import org.gradle.api.tasks.testing.logging.TestLogEvent
import org.jetbrains.kotlin.gradle.dsl.JvmTarget
import org.jetbrains.kotlin.gradle.tasks.KotlinCompile

plugins {
    alias(libs.plugins.android.library)
    alias(libs.plugins.kotlin.android)
    alias(libs.plugins.protobuf)
}

val pkg: String = providers.gradleProperty("amneziawgPackageName").get()
val protobufVersion = libs.versions.protobuf.get()
val connectKotlinVersion = libs.versions.connectrpc.get()
// The generator is a platform-independent fat JAR; resolve it explicitly so
// the Protobuf Gradle plugin doesn't append a native OS executable classifier.
val connectKotlinGenerator = configurations.create("connectKotlinGenerator") {
    isTransitive = false
}
dependencies.add(
    connectKotlinGenerator.name,
    "com.connectrpc:protoc-gen-connect-kotlin:$connectKotlinVersion",
)
val rustJniLibs = layout.buildDirectory.dir("generated/rust-jniLibs")
val hostRustLibraryName = System.mapLibraryName("awg_rust")
val hostRustLibrary = file("rust/target/release/$hostRustLibraryName")

protobuf {
    protoc {
        artifact = "com.google.protobuf:protoc:$protobufVersion"
    }
    plugins {
        create("connect-kotlin") {
            path = connectKotlinGenerator.singleFile.absolutePath
        }
    }
    generateProtoTasks {
        all().configureEach {
            inputs.files(connectKotlinGenerator)
            builtins {
                id("java") {
                    option("lite")
                }
            }
            plugins {
                create("connect-kotlin")
            }
        }
    }
}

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
        fileTree("../proto"),
        file("rust/build.rs"),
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
        fileTree("../proto"),
        file("rust/build.rs"),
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
    defaultConfig {
        consumerProguardFiles("consumer-rules.pro")
    }
    sourceSets.getByName("main").jniLibs.srcDir(rustJniLibs)
    val mainProtoSources = (sourceSets.getByName("main") as ExtensionAware)
        .extensions.getByName("proto") as SourceDirectorySet
    mainProtoSources.srcDir(rootProject.file("proto"))
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    // See ui/build.gradle.kts: namespace must match the source packages
    // (org.amnezia.awg.*), not the fork's applicationId in pkg. pkg is
    // still used above for the CMake ANDROID_PACKAGE_NAME (the actual
    // applicationId at runtime).
    namespace = "org.amnezia.awg.tunnel"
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

tasks.withType<KotlinCompile>().configureEach {
    compilerOptions.jvmTarget.set(JvmTarget.JVM_17)
}

dependencies {
    implementation(libs.androidx.annotation)
    implementation(libs.androidx.collection)
    implementation(libs.connect.kotlin.google.javalite.ext)
    implementation(libs.connect.kotlin.okhttp)
    implementation(libs.kotlinx.coroutines.android)
    implementation(libs.okhttp)
    implementation(libs.protobuf.javalite)
    implementation(libs.protobuf.kotlin.lite)
    compileOnly(libs.jsr305)
    testImplementation(libs.junit)
}
