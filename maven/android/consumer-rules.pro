# R8 applies these to every app that depends on this library. JNA looks up `UniffiLib` method names
# as symbols in libpubkycore.so, and JNI looks up `RustlsInit` by class and method name.
-keep class uniffi.pubkycore.** { *; }
-keep class com.sun.jna.** { *; }
-dontwarn java.awt.**
