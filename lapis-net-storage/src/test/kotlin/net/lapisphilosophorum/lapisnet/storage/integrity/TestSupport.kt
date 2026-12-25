package net.lapisphilosophorum.lapisnet.storage.integrity

import net.lapisphilosophorum.lapisnet.identity.DualKeyIdentity
import java.nio.file.Files
import java.nio.file.Path
import java.security.SecureRandom
import kotlin.time.Duration.Companion.hours

internal fun newDirectory(): Path = Files.createTempDirectory("rollback-test")

internal fun service(
    directory: Path,
    identity: DualKeyIdentity,
    limits: ScanLimits = ScanLimits(),
): RollbackWatermarkService =
    RollbackWatermarkService(
        directory,
        identity,
        IntegrityLocations.DEFAULT,
        1.hours,
        1.hours,
        limits,
        SecureRandom(),
    )

internal fun write(
    directory: Path,
    relative: String,
    content: String,
): Path {
    val file = directory.resolve(relative)
    Files.createDirectories(file.parent)
    Files.writeString(file, content)
    return file
}

/** One run of a node: check, optionally act, stop cleanly; returns the result of the check. */
internal fun run(
    directory: Path,
    identity: DualKeyIdentity,
    act: (RollbackWatermarkService) -> Unit = {},
): StorageIntegrityStatus {
    val service = service(directory, identity)
    val status = service.checkBeforeOpen()
    act(service)
    service.close()
    return status
}
