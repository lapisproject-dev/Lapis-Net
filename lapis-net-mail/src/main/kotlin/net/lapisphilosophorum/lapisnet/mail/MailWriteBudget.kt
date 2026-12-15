package net.lapisphilosophorum.lapisnet.mail

/**
 * How many bytes per second [EncryptedFileMailFolderStore] may write. Strangers decide how much arrives in the inbox,
 * so it has its own, smaller budget and cannot delay the sent folder. Each budget saves up at most its burst.
 */
data class MailWriteBudget(
    val inboxBytesPerSecond: Long = 256L * 1024,
    val inboxBurstBytes: Long = 16L * 1024 * 1024,
    val sentBytesPerSecond: Long = 2L * 1024 * 1024,
    val sentBurstBytes: Long = 64L * 1024 * 1024,
) {
    init {
        require(inboxBytesPerSecond > 0 && sentBytesPerSecond > 0) { "write rates must be positive" }
        require(inboxBurstBytes > 0 && sentBurstBytes > 0) { "write bursts must be positive" }
    }
}
