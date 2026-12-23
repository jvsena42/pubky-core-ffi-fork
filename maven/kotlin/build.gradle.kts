import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    id("org.jetbrains.kotlin.jvm")
    `java-library`
    `maven-publish`
}

// The committed binding, compiled once for Android and the desktop.
sourceSets.main { kotlin.setSrcDirs(listOf("../../bindings/android")) }
kotlin.compilerOptions.jvmTarget.set(JvmTarget.JVM_11)
java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
    withSourcesJar()
}

dependencies {
    // Consumers declare JNA: Android needs its AAR and a desktop JVM its JAR, and both on one
    // classpath duplicate every class.
    compileOnly("net.java.dev.jna:jna:5.19.1")
}

publishing.publications.register<MavenPublication>("release") { from(components["java"]) }
