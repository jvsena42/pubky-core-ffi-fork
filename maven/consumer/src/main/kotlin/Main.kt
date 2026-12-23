import uniffi.pubkycore.generateSecretKey

/** The first call also compares every checksum of the binding with the library. */
fun main() {
    val answer = generateSecretKey()
    check(answer.first() == "false") { "generateSecretKey failed: $answer" }
    println("libpubkycore answered")
}
