package net.lapisphilosophorum.lapisnet.browser

import net.lapisphilosophorum.lapisnet.identity.Secp256k1KeyPair
import net.lapisphilosophorum.lapisnet.mail.EncryptedFileMailFolderStore
import net.lapisphilosophorum.lapisnet.mail.InboxIndex
import net.lapisphilosophorum.lapisnet.mail.SentFolder
import java.nio.file.Path

/** The directories of the encrypted mail folders inside the data directory. */
internal const val MAIL_INBOX_DIRECTORY = "mail-inbox"
internal const val MAIL_SENT_DIRECTORY = "mail-sent"

/**
 * Whether the inbox and the sent folder are kept on disk (in every mode, including anonymity mode), the same default
 * as the DM history. A single place for a later operator setting; there is none yet.
 */
internal const val PERSIST_MAIL_FOLDERS = true

/** The two mail folder stores of one [BrowserServer]. */
internal class MailFolderStores(
    private val dataDirectory: Path,
    private val ownKeyPair: Secp256k1KeyPair,
) : AutoCloseable {
    var inbox: EncryptedFileMailFolderStore? = null
        private set
    var sent: EncryptedFileMailFolderStore? = null
        private set

    /** For `InboxGossip.attach`: runs before the inbox is reachable from the network. */
    fun restoreInbox(index: InboxIndex) {
        inbox =
            EncryptedFileMailFolderStore.openAndRestoreInbox(
                dataDirectory.resolve(MAIL_INBOX_DIRECTORY),
                ownKeyPair,
                index,
            )
    }

    fun restoreSent(folder: SentFolder) {
        sent =
            EncryptedFileMailFolderStore.openAndRestoreSent(
                dataDirectory.resolve(MAIL_SENT_DIRECTORY),
                ownKeyPair,
                folder,
            )
    }

    /** Writes what is pending; idempotent. The sent folder first: it is the user's own mail. */
    override fun close() {
        runCatching { sent?.close() }
        runCatching { inbox?.close() }
    }
}
