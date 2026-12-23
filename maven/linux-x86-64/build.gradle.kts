plugins {
    `java-library`
    `maven-publish`
}

java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
}

dependencies {
    api(project(":kotlin"))
    // Two versions in one app fail to resolve, rather than at the first call into the library.
    constraints {
        api("io.github.jvsena42:pubky-core-ffi-kotlin") { version { strictly(project.version.toString()) } }
    }
}

// JNA extracts the library from `linux-x86-64/` on the classpath.
val library = rootProject.layout.projectDirectory.file("libs/linux-x86-64/libpubkycore.so").asFile
tasks.processResources {
    from(library) { into("linux-x86-64") }
    doFirst { check(library.isFile) { "$library is missing: see build.gradle.kts" } }
}

publishing.publications.register<MavenPublication>("release") { from(components["java"]) }
