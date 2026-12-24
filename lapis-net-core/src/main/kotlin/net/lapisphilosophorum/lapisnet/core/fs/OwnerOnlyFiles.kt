package net.lapisphilosophorum.lapisnet.core.fs

import java.io.IOException
import java.nio.file.FileVisitResult
import java.nio.file.Files
import java.nio.file.LinkOption
import java.nio.file.Path
import java.nio.file.SimpleFileVisitor
import java.nio.file.attribute.BasicFileAttributes
import java.nio.file.attribute.PosixFileAttributeView
import java.nio.file.attribute.PosixFilePermission
import java.nio.file.attribute.PosixFilePermissions

/**
 * Local-API hardening: owner-only (0700 / 0600) data directories.
 *
 * `Files.createDirectories` without an attribute creates components with the process umask (typically 0775), and
 * only the leaf was ever tightened, so `~/.lapisnet`, `blocks/` and the shard directories were readable by other
 * local users. This helper creates every missing component as 0700 and can pull an existing tree down to
 * owner-only at start. It never logs (callers log counters, never paths) and never throws for a failed chmod.
 */
object OwnerOnlyFiles {
    val DIRECTORY_PERMISSIONS: Set<PosixFilePermission> =
        setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE, PosixFilePermission.OWNER_EXECUTE)
    val FILE_PERMISSIONS: Set<PosixFilePermission> =
        setOf(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)

    private val GROUP_OTHER =
        setOf(
            PosixFilePermission.GROUP_READ,
            PosixFilePermission.GROUP_WRITE,
            PosixFilePermission.GROUP_EXECUTE,
            PosixFilePermission.OTHERS_READ,
            PosixFilePermission.OTHERS_WRITE,
            PosixFilePermission.OTHERS_EXECUTE,
        )

    /** Whether the file system of [path] supports POSIX permissions. */
    fun isPosix(path: Path): Boolean = path.fileSystem.supportedFileAttributeViews().contains("posix")

    /**
     * Creates [dir] and every missing parent as rwx------ (POSIX); existing components are left untouched
     * (use [tighten] for those). On a non-POSIX file system this is a plain `createDirectories`.
     */
    fun createDirectories(dir: Path): Path {
        if (!isPosix(dir)) return Files.createDirectories(dir)
        return Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(DIRECTORY_PERMISSIONS))
    }

    /** Sets [perms] on [path] without following a symlink (guards against a symlink swapped in between check and set). */
    fun interface PermissionSetter {
        fun set(
            path: Path,
            perms: Set<PosixFilePermission>,
        )

        companion object {
            val NOFOLLOW: PermissionSetter =
                PermissionSetter { path, perms ->
                    val view =
                        Files.getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
                            ?: throw IOException("no POSIX view")
                    view.setPermissions(perms)
                }
        }
    }

    data class TightenReport(
        val posix: Boolean,
        val directoriesTightened: Int,
        val filesTightened: Int,
        val notPermitted: Int,
        val skippedLinks: Int,
        val truncated: Boolean,
    )

    /**
     * Removes the group and other bits from [root] and, if [recursive], every descendant. Symlinks are never
     * followed and never changed (counted in `skippedLinks`); only entries that really carry a group/other bit are
     * touched (idempotent); owner bits stay as they are. Failures are counted, never thrown. At most [maxEntries]
     * entries are visited (`truncated` is set beyond that). Does nothing on a non-POSIX file system.
     */
    fun tighten(
        root: Path,
        recursive: Boolean = true,
        maxEntries: Int = 2_000_000,
        setter: PermissionSetter = PermissionSetter.NOFOLLOW,
    ): TightenReport {
        if (!isPosix(root)) return TightenReport(false, 0, 0, 0, 0, false)
        val real =
            try {
                root.toRealPath()
            } catch (e: IOException) {
                return TightenReport(true, 0, 0, 1, 0, false)
            } catch (e: SecurityException) {
                return TightenReport(true, 0, 0, 1, 0, false)
            }
        var dirs = 0
        var files = 0
        var denied = 0
        var links = 0
        var visited = 0
        var truncated = false

        fun handle(
            path: Path,
            attrs: BasicFileAttributes,
        ) {
            if (attrs.isSymbolicLink) {
                links++
                return
            }
            if (!attrs.isDirectory && !attrs.isRegularFile) return
            try {
                val current =
                    Files
                        .getFileAttributeView(path, PosixFileAttributeView::class.java, LinkOption.NOFOLLOW_LINKS)
                        .readAttributes()
                        .permissions()
                if (current.none { it in GROUP_OTHER }) return
                setter.set(path, current - GROUP_OTHER)
                if (attrs.isDirectory) dirs++ else files++
            } catch (e: IOException) {
                denied++
            } catch (e: SecurityException) {
                denied++
            } catch (e: UnsupportedOperationException) {
                denied++
            }
        }

        val visitor =
            object : SimpleFileVisitor<Path>() {
                override fun preVisitDirectory(
                    dir: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    if (++visited > maxEntries) {
                        truncated = true
                        return FileVisitResult.TERMINATE
                    }
                    handle(dir, attrs)
                    return if (recursive) FileVisitResult.CONTINUE else FileVisitResult.SKIP_SUBTREE
                }

                override fun visitFile(
                    file: Path,
                    attrs: BasicFileAttributes,
                ): FileVisitResult {
                    if (++visited > maxEntries) {
                        truncated = true
                        return FileVisitResult.TERMINATE
                    }
                    handle(file, attrs)
                    return FileVisitResult.CONTINUE
                }

                override fun visitFileFailed(
                    file: Path,
                    exc: IOException,
                ): FileVisitResult {
                    denied++
                    return FileVisitResult.CONTINUE
                }
            }
        try {
            Files.walkFileTree(real, emptySet(), Int.MAX_VALUE, visitor)
        } catch (e: IOException) {
            denied++
        } catch (e: SecurityException) {
            denied++
        }
        return TightenReport(true, dirs, files, denied, links, truncated)
    }
}
