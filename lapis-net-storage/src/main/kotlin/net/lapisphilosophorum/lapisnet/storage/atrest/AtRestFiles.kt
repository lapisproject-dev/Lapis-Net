package net.lapisphilosophorum.lapisnet.storage.atrest

import net.lapisphilosophorum.lapisnet.core.fs.OwnerOnlyFiles
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.FileChannel
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.StandardCopyOption
import java.nio.file.StandardOpenOption
import java.nio.file.attribute.PosixFilePermissions

/**
 * File operations of the stores that encrypt at rest. Exceptions never carry a cause, because its message would
 * contain the path; [writeAtomically] and [ensureOwnerOnlyDirectory] name only [what] and the exception class.
 */
object AtRestFiles {
    /** Writes [content] to a `0600` temporary file, syncs it and renames it over [file]. */
    fun writeAtomically(
        file: Path,
        content: ByteArray,
        what: String,
    ) {
        writeAtomically(file, content, what, file.resolveSibling(file.fileName.toString() + ".tmp"))
    }

    /**
     * [writeAtomically] through the caller's own temporary file [tmp]: concurrent writers of the same [file] need
     * different names, or their `CREATE_NEW` collide. [beforeRename] sees the synced temporary file and may throw:
     * [file] then stays as it was and the temporary file is removed.
     */
    fun writeAtomically(
        file: Path,
        content: ByteArray,
        what: String,
        tmp: Path,
        beforeRename: ((Path) -> Unit)? = null,
    ) {
        try {
            Files.deleteIfExists(tmp)
            val options = setOf(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE)
            val posix = "posix" in tmp.fileSystem.supportedFileAttributeViews()
            val channel =
                if (posix) {
                    val ownerOnly = PosixFilePermissions.fromString("rw-------")
                    FileChannel.open(tmp, options, PosixFilePermissions.asFileAttribute(ownerOnly))
                } else {
                    FileChannel.open(tmp, options)
                }
            channel.use {
                val buffer = ByteBuffer.wrap(content)
                while (buffer.hasRemaining()) it.write(buffer)
                it.force(true)
            }
            if (beforeRename != null) {
                var passed = false
                try {
                    beforeRename(tmp)
                    passed = true
                } finally {
                    if (!passed) runCatching { Files.deleteIfExists(tmp) }
                }
            }
            try {
                Files.move(tmp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING)
            }
            if (posix) {
                runCatching { Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------")) }
            }
            // best effort: makes the rename itself durable where the platform allows opening a directory
            runCatching {
                FileChannel.open(file.toAbsolutePath().parent, StandardOpenOption.READ).use { it.force(true) }
            }
        } catch (e: IOException) {
            runCatching { Files.deleteIfExists(tmp) }
            throw IOException("$what file could not be written (${e.javaClass.simpleName})")
        }
    }

    /** Reads at most [limit] bytes, never through a symbolic link; `null` if the file is longer. */
    fun readBounded(
        path: Path,
        limit: Int,
    ): ByteArray? {
        val bytes = Files.newInputStream(path, LinkOption.NOFOLLOW_LINKS).use { it.readNBytes(limit + 1) }
        return bytes.takeIf { it.size <= limit }
    }

    /**
     * Renames [path] to `.unreadable`, or `.unreadable.N` if taken (at most [maxSlots] of them), never overwriting.
     * `false` if no slot is free or the rename failed, in which case [onError] is told.
     */
    fun moveAside(
        path: Path,
        maxSlots: Int = 8,
        onError: (IOException) -> Unit = {},
    ): Boolean {
        val base = path.fileName.toString() + ".unreadable"
        for (slot in 0 until maxSlots) {
            val aside = path.resolveSibling(if (slot == 0) base else "$base.$slot")
            if (!Files.notExists(aside, LinkOption.NOFOLLOW_LINKS)) continue
            return try {
                Files.move(path, aside)
                true
            } catch (e: IOException) {
                onError(e)
                false
            }
        }
        return false
    }

    /** Creates [dir] (mode `0700` where supported) if it does not exist. */
    fun ensureOwnerOnlyDirectory(
        dir: Path,
        what: String,
    ) {
        if (Files.exists(dir)) return
        try {
            OwnerOnlyFiles.createDirectories(dir)
        } catch (e: IOException) {
            throw IOException("$what directory could not be created (${e.javaClass.simpleName})")
        }
        runCatching { Files.setPosixFilePermissions(dir, PosixFilePermissions.fromString("rwx------")) }
    }
}
