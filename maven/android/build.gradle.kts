plugins {
    id("com.android.library")
    `maven-publish`
}

val jniLibs = rootProject.layout.projectDirectory.dir("libs/jniLibs")

android {
    namespace = "io.github.jvsena42.pubkycore"
    compileSdk = 36
    defaultConfig {
        // The API level cargo-ndk links the libraries against.
        minSdk = 21
        consumerProguardFiles("consumer-rules.pro")
        // Otherwise the compileSdk above, which nothing in here needs of an app.
        aarMetadata { minCompileSdk = 21 }
    }
    sourceSets["main"].jniLibs.directories.add(jniLibs.asFile.path)
    // Already stripped, and consumers pin their hashes.
    packaging { jniLibs.keepDebugSymbols += "**/libpubkycore.so" }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    publishing { singleVariant("release") }
}

dependencies {
    api(project(":kotlin"))
    // Two versions in one app fail to resolve, rather than at the first call into the library.
    constraints {
        api("io.github.jvsena42:pubky-core-ffi-kotlin") { version { strictly(project.version.toString()) } }
    }
}

val checkLibraries = tasks.register("checkLibraries") {
    val files = listOf("arm64-v8a", "armeabi-v7a", "x86", "x86_64")
        .map { jniLibs.file("$it/libpubkycore.so").asFile }
    doLast { files.forEach { check(it.isFile) { "$it is missing: see build.gradle.kts" } } }
}
tasks.named("preBuild") { dependsOn(checkLibraries) }

publishing.publications.register<MavenPublication>("release") {
    afterEvaluate { from(components["release"]) }
}
