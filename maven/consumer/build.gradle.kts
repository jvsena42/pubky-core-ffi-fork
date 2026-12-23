plugins {
    id("org.jetbrains.kotlin.jvm") version "2.4.21"
    application
}

val row = providers.gradleProperty("ffiRow").getOrElse("linux-x86-64")
val ffiVersion = providers.gradleProperty("ffiVersion").get()

dependencies {
    implementation("io.github.jvsena42:pubky-core-ffi-$row:$ffiVersion")
    implementation("net.java.dev.jna:jna:5.19.1")
}

application { mainClass.set("MainKt") }
