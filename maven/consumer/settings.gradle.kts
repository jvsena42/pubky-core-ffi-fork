// A project with no library committed: it resolves the published artifacts and calls the library.
//
//   ../gradlew -p consumer run -PffiVersion=0.20.2 -PffiRepository=<url or path of a Maven repository>
pluginManagement {
    repositories {
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    repositories {
        exclusiveContent {
            forRepository {
                maven(
                    providers.gradleProperty("ffiRepository")
                        .getOrElse("https://jvsena42.github.io/pubky-core-ffi-fork/maven/"),
                )
            }
            filter { includeGroup("io.github.jvsena42") }
        }
        mavenCentral()
    }
}

rootProject.name = "consumer"
