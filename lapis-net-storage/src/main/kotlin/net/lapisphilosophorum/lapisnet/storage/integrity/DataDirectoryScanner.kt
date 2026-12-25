package net.lapisphilosophorum.lapisnet.storage.integrity

import java.io.IOException
import java.nio.ByteBuffer
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.NoSuchFileException
import java.nio.file.Path
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.FileTime
import java.security.MessageDigest

private const val READ_BUFFER_BYTES = 64 * 1024

/** Bounds of one scan. */
internal data class ScanLimits(
    val perFileHashBytes: Long = 8L * 1024 * 1024,
    val totalHashBytes: Long = 512L * 1024 * 1024,
    /** Directory entries looked at per location; beyond it the category counts as incompletely listed. */
    val maxDirectoryEntries: Int = 262_144,
    val maxMatchesPerLocation: Int = 65_536,
)

/** One present file. [digest] is `null` if only its existence is known (too large, over budget, unreadable, link). */
internal data class ScannedFile(
    val category: IntegrityCategory,
    val nameTag: Long,
    val digest: Long?,
)

/**
 * [watched] are the categories the scan covered at all; [incomplete] those whose listing is not trustworthy, so that
 * a file not found in them says nothing.
 */
internal data class ScanResult(
    val files: List<ScannedFile>,
    val watched: Set<IntegrityCategory>,
    val incomplete: Set<IntegrityCategory> = emptySet(),
    val overflow: Int = 0,
)

/** Digests of an earlier scan of this run, reused while file key, size and modification time are unchanged. */
internal class ScanCache {
    data class Stamp(
        val fileKey: Any?,
        val size: Long,
        val modified: FileTime,
    )

    private val entries = HashMap<String, Pair<Stamp, Long>>()

    fun get(
        relative: String,
        stamp: Stamp,
    ): Long? = entries[relative]?.takeIf { it.first == stamp }?.second

    fun put(
        relative: String,
        stamp: Stamp,
        digest: Long,
    ) {
        entries[relative] = stamp to digest
    }

    fun retain(seen: Set<String>) {
        entries.keys.retainAll(seen)
    }
}

/**
 * Lists and hashes the watched files below [dataDirectory]. Symbolic links are never followed, only regular files are
 * read, and the order (location order, then file name) is deterministic, so that the hash budget always cuts at the
 * same place. Never throws for file system trouble and never logs.
 */
internal class DataDirectoryScanner(
    private val dataDirectory: Path,
    private val locations: List<TrackedLocation>,
    private val limits: ScanLimits = ScanLimits(),
    private val nameTag: (String) -> Long,
) {
    private class Pass(
        var budget: Long,
        val cache: ScanCache?,
        val reuse: Boolean,
        val deadlineNanos: Long?,
    ) {
        val files = ArrayList<ScannedFile>()
        val seen = HashSet<String>()
        val incomplete = HashSet<IntegrityCategory>()
        var overflow = 0
    }

    /**
     * [cache] is filled with every digest; it is only consulted if [reuse]. After [deadlineNanos] (a
     * [System.nanoTime] value) files are no longer read.
     */
    fun scan(
        cache: ScanCache? = null,
        reuse: Boolean = false,
        deadlineNanos: Long? = null,
    ): ScanResult {
        val pass = Pass(limits.totalHashBytes, cache, reuse, deadlineNanos)
        for (location in locations) scanLocation(location, pass)
        cache?.retain(pass.seen)
        return ScanResult(
            pass.files,
            locations.mapTo(HashSet()) { it.category },
            pass.incomplete,
            pass.overflow,
        )
    }

    private fun scanLocation(
        location: TrackedLocation,
        pass: Pass,
    ) {
        val directory = location.subdirectory?.let { dataDirectory.resolve(it) } ?: dataDirectory
        if (location.subdirectory != null) {
            if (Files.notExists(directory, LinkOption.NOFOLLOW_LINKS)) return
            // a linked (or replaced) store directory: the stores may follow it, we do not and judge nothing
            if (!Files.isDirectory(directory, LinkOption.NOFOLLOW_LINKS)) {
                pass.incomplete += location.category
                return
            }
        }
        for (name in matchingNames(directory, location, pass)) {
            val relative = location.subdirectory?.let { "$it/$name" } ?: name
            scanFile(location.category, directory.resolve(name), relative, pass)
        }
    }

    private fun matchingNames(
        directory: Path,
        location: TrackedLocation,
        pass: Pass,
    ): List<String> {
        val match = location.match
        if (match is FileMatch.Exact) {
            val file = directory.resolve(match.name)
            return if (Files.notExists(file, LinkOption.NOFOLLOW_LINKS)) emptyList() else listOf(match.name)
        }
        val suffix = (match as FileMatch.Suffix).suffix
        val names = ArrayList<String>()
        try {
            Files.newDirectoryStream(directory).use { stream ->
                var looked = 0
                for (path in stream) {
                    if (++looked > limits.maxDirectoryEntries) {
                        pass.incomplete += location.category
                        break
                    }
                    val name = path.fileName.toString()
                    if (name.endsWith(suffix) && ".unreadable" !in name) names += name
                }
            }
        } catch (_: NoSuchFileException) {
            return emptyList()
        } catch (_: IOException) {
            pass.incomplete += location.category
        } catch (_: RuntimeException) {
            pass.incomplete += location.category
        }
        names.sort()
        if (names.size <= limits.maxMatchesPerLocation) return names
        pass.incomplete += location.category
        pass.overflow += names.size - limits.maxMatchesPerLocation
        return names.subList(0, limits.maxMatchesPerLocation)
    }

    private fun scanFile(
        category: IntegrityCategory,
        file: Path,
        relative: String,
        pass: Pass,
    ) {
        val digest =
            try {
                val attributes = Files.readAttributes(file, BasicFileAttributes::class.java, LinkOption.NOFOLLOW_LINKS)
                if (attributes.isRegularFile) digestOf(file, relative, attributes, pass) else null
            } catch (_: NoSuchFileException) {
                return
            } catch (_: IOException) {
                null
            }
        pass.seen += relative
        pass.files += ScannedFile(category, nameTag(relative), digest)
    }

    private fun digestOf(
        file: Path,
        relative: String,
        attributes: BasicFileAttributes,
        pass: Pass,
    ): Long? {
        val stamp = ScanCache.Stamp(attributes.fileKey(), attributes.size(), attributes.lastModifiedTime())
        if (pass.reuse) pass.cache?.get(relative, stamp)?.let { return it }
        val size = attributes.size()
        if (size > limits.perFileHashBytes || size > pass.budget) return null
        if (pass.deadlineNanos != null && System.nanoTime() - pass.deadlineNanos > 0) return null
        val sha = MessageDigest.getInstance("SHA-256")
        var total = 0L
        Files.newInputStream(file, LinkOption.NOFOLLOW_LINKS).use { input ->
            val buffer = ByteArray(READ_BUFFER_BYTES)
            while (true) {
                val read = input.read(buffer)
                if (read < 0) break
                total += read
                // grew while we read it
                if (total > limits.perFileHashBytes) return null
                sha.update(buffer, 0, read)
            }
        }
        pass.budget -= total
        val digest = ByteBuffer.wrap(sha.digest()).getLong()
        pass.cache?.put(relative, stamp, digest)
        return digest
    }
}
