package net.lapisphilosophorum.lapisnet.browser

import ch.qos.logback.classic.Level
import ch.qos.logback.classic.Logger
import ch.qos.logback.classic.spi.ILoggingEvent
import ch.qos.logback.core.read.ListAppender
import io.ipfs.cid.Cid
import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.collections.shouldBeEmpty
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldNotContain
import org.slf4j.LoggerFactory
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

private fun cid(n: Int): Cid = deriveBodyCid("manifest entry $n".toByteArray())

private fun tempFile(): Path = Files.createTempDirectory("post-index").resolve("post-index.manifest")

private const val HEADER_LINE = "lapis-post-index v1\n"

class PostIndexManifestTest :
    FunSpec({
        test("round trip in append order, idempotent, owner-only") {
            val file = tempFile()
            val manifest = PostIndexManifest(file)
            manifest.load().shouldBeEmpty()
            Files.exists(file) shouldBe false
            manifest.append(cid(1)) shouldBe true
            manifest.append(cid(2)) shouldBe true
            manifest.append(cid(1)) shouldBe true
            PostIndexManifest(file).load() shouldBe listOf(cid(1), cid(2))
            Files.readAllLines(file).size shouldBe 3
            if ("posix" in file.fileSystem.supportedFileAttributeViews()) {
                PosixFilePermissions.toString(Files.getPosixFilePermissions(file)) shouldBe "rw-------"
            }
            manifest.close()
            manifest.append(cid(3)) shouldBe false
        }

        test("the cap holds, across reopening too") {
            val file = tempFile()
            val manifest = PostIndexManifest(file, maxEntries = 2)
            manifest.append(cid(1)) shouldBe true
            manifest.append(cid(2)) shouldBe true
            manifest.append(cid(3)) shouldBe false
            val reopened = PostIndexManifest(file, maxEntries = 2)
            reopened.load() shouldBe listOf(cid(1), cid(2))
            reopened.append(cid(3)) shouldBe false
        }

        test("garbage and cut-off lines are skipped, and the next append starts a new line") {
            val file = tempFile()
            val long = "b".repeat(500)
            Files.writeString(
                file,
                "$HEADER_LINE${cid(1)}\nnot a cid\n\n$long\n${cid(2)}\n${cid(3).toString().take(20)}",
            )
            val manifest = PostIndexManifest(file)
            manifest.load() shouldBe listOf(cid(1), cid(2))
            manifest.append(cid(4)) shouldBe true
            PostIndexManifest(file).load() shouldBe listOf(cid(1), cid(2), cid(4))
        }

        test("an unknown header is neither read nor written") {
            val file = tempFile()
            val content = "lapis-post-index v2\n${cid(1)}\n"
            Files.writeString(file, content)
            val manifest = PostIndexManifest(file)
            manifest.load().shouldBeEmpty()
            manifest.append(cid(2)) shouldBe false
            Files.readString(file) shouldBe content
        }

        test("an empty file or a cut-off header is rewritten") {
            for (content in listOf("", "lapis-post")) {
                val file = tempFile()
                Files.writeString(file, content)
                val manifest = PostIndexManifest(file)
                manifest.load().shouldBeEmpty()
                manifest.append(cid(1)) shouldBe true
                PostIndexManifest(file).load() shouldBe listOf(cid(1))
            }
        }

        test("an oversized file is read only up to the bound and not extended") {
            val file = tempFile()
            val content = HEADER_LINE + (1..100).joinToString("") { "${cid(it)}\n" }
            Files.writeString(file, content)
            val manifest = PostIndexManifest(file, maxEntries = 3)
            manifest.load() shouldBe listOf(cid(1), cid(2), cid(3))
            manifest.append(cid(200)) shouldBe false
            Files.readString(file) shouldBe content
        }

        test("no CID appears in any log line") {
            val file = tempFile()
            Files.writeString(file, "$HEADER_LINE${cid(1)}\ngarbage-${cid(2)}\n")
            val appender = ListAppender<ILoggingEvent>().also { it.start() }
            val root = LoggerFactory.getLogger(Logger.ROOT_LOGGER_NAME) as Logger
            val previous = root.level
            root.level = Level.ALL
            root.addAppender(appender)
            try {
                val manifest = PostIndexManifest(file)
                manifest.load()
                manifest.append(cid(3))
            } finally {
                root.detachAppender(appender)
                root.level = previous
            }
            val log = appender.list.joinToString("\n") { it.formattedMessage }
            for (n in 1..3) log shouldNotContain cid(n).toString()
        }
    })
