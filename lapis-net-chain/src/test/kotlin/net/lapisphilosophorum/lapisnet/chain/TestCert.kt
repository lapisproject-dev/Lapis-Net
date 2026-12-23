package net.lapisphilosophorum.lapisnet.chain

import java.io.File
import java.nio.file.Files
import java.security.KeyStore
import java.security.cert.X509Certificate
import java.util.concurrent.TimeUnit
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.TrustManagerFactory

/** A self-signed test certificate with its key, generated once with the JDK's own `keytool` (no extra dependency). */
internal class TestCert(
    val keyStore: KeyStore,
) {
    val certificate: X509Certificate = keyStore.getCertificate(ALIAS) as X509Certificate

    /** A trust manager factory that trusts exactly this certificate (the self-signed leaf is its own anchor). */
    fun trustFactory(): TrustManagerFactory {
        val trust = KeyStore.getInstance("PKCS12").also { it.load(null, null) }
        trust.setCertificateEntry("anchor", certificate)
        return TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).also { it.init(trust) }
    }

    fun keyManagerFactory(): KeyManagerFactory =
        KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).also { it.init(keyStore, PASSWORD) }

    fun spkiPin(): String = "spki-sha256=" + sha256(certificate.publicKey.encoded)

    fun certPin(): String = "cert-sha256=" + sha256(certificate.encoded)

    companion object {
        const val ALIAS = "test"
        val PASSWORD = "changeit".toCharArray()

        /** [san] is a keytool SAN extension value, for example `ip:127.0.0.1` or `dns:tls.lapis.invalid`. */
        fun generate(san: String): TestCert {
            val dir = Files.createTempDirectory("electrum-tls-test")
            val file = File(dir.toFile(), "keystore.p12")
            val keytool = File(System.getProperty("java.home"), "bin/keytool").path
            val process =
                ProcessBuilder(
                    keytool,
                    "-genkeypair",
                    "-alias",
                    ALIAS,
                    "-keyalg",
                    "EC",
                    "-groupname",
                    "secp256r1",
                    "-dname",
                    "CN=lapis-net-test",
                    "-validity",
                    "30",
                    "-ext",
                    "SAN=$san",
                    "-storetype",
                    "PKCS12",
                    "-keystore",
                    file.path,
                    "-storepass",
                    String(PASSWORD),
                    "-keypass",
                    String(PASSWORD),
                ).redirectErrorStream(true).start()
            val output = process.inputStream.readAllBytes()
            check(
                process.waitFor(60, TimeUnit.SECONDS) && process.exitValue() == 0,
            ) { "keytool failed: ${String(output)}" }
            val store = KeyStore.getInstance("PKCS12")
            file.inputStream().use { store.load(it, PASSWORD) }
            dir.toFile().deleteRecursively()
            return TestCert(store)
        }

        private fun sha256(bytes: ByteArray): String =
            java.security.MessageDigest
                .getInstance("SHA-256")
                .digest(bytes)
                .joinToString("") { "%02x".format(it) }
    }
}
