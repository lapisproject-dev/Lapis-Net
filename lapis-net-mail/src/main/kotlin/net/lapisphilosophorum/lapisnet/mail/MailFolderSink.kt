package net.lapisphilosophorum.lapisnet.mail

/**
 * Told about changes of [InboxIndex]/[SentFolder]. Called under the monitor of the index/folder, so an
 * implementation must not block, do I/O or take a lock that is ever held while calling into the index/folder.
 */
internal interface MailFolderSink<T> {
    fun added(message: T)

    fun removed(contentId: MailContentId)
}
