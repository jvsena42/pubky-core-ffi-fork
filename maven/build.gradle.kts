// Packages libraries that are already built. It never compiles Rust and never changes a library.
//
//   maven/libs/jniLibs/<abi>/libpubkycore.so
//   maven/libs/linux-x86-64/libpubkycore.so
//   maven/libs/darwin-aarch64/libpubkycore.dylib
//
//   ./gradlew publishAllPublicationsToDistRepository -PffiVersion=0.20.2   -> build/maven-repo
//   ./gradlew publishToMavenLocal -PffiVersion=0.0.0-local                 -> try a local build in an app
plugins {
    id("com.android.library") version "9.5.3" apply false
    id("org.jetbrains.kotlin.jvm") version "2.4.21" apply false
}

subprojects {
    group = "io.github.jvsena42"
    version = providers.gradleProperty("ffiVersion").getOrElse("0.0.0-SNAPSHOT")

    // The same input gives the same archive.
    tasks.withType<AbstractArchiveTask>().configureEach {
        isPreserveFileTimestamps = false
        isReproducibleFileOrder = true
    }

    plugins.withId("maven-publish") {
        extensions.configure<PublishingExtension> {
            repositories.maven {
                name = "dist"
                url = uri(rootProject.layout.buildDirectory.dir("maven-repo"))
            }
            publications.withType<MavenPublication>().configureEach {
                artifactId = "pubky-core-ffi-${project.name}"
                pom {
                    name.set(artifactId)
                    description.set("Pubky core bindings and native libraries, from pubky-core-ffi-fork.")
                    url.set("https://github.com/jvsena42/pubky-core-ffi-fork")
                    licenses {
                        license {
                            name.set("MIT")
                            url.set("https://github.com/jvsena42/pubky-core-ffi-fork/blob/main/LICENSE")
                        }
                    }
                    scm { url.set("https://github.com/jvsena42/pubky-core-ffi-fork") }
                }
            }
        }
    }
}
