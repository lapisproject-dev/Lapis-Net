package net.lapisphilosophorum.lapisnet.browser

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe
import io.kotest.matchers.string.shouldContain
import java.util.concurrent.CountDownLatch
import kotlin.time.Duration.Companion.seconds

/** The "Remove contact" UI of `dm.html`/`dm.js`, run by the real page code in HtmlUnit against a stub node. */
private fun DmUi.activeId() = ev("document.activeElement ? document.activeElement.id : 'none'")

private fun DmUi.text(id: String) = ev("document.getElementById('$id').textContent")

private fun DmUi.openAcceptedA() {
    node.acceptedA = true
    open(PEER_A)
    waitFor("accepted status") { text("dm-contact-status-text") == "Accepted contact" }
}

private fun DmUi.escape() {
    ev(
        "document.getElementById('dm-remove-confirm').dispatchEvent(" +
            "new KeyboardEvent('keydown', {key: 'Escape', bubbles: true}))",
    )
    client.waitForBackgroundJavaScript(300)
}

class DmContactRemoveUiTest :
    FunSpec({
        test("an accepted contact shows the status and Remove contact, not Accept").config(timeout = 90.seconds) {
            withDmUi { ui ->
                ui.openAcceptedA()
                ui.hidden("dm-remove-button") shouldBe false
                ui.hidden("dm-accept-button") shouldBe true
                ui.hidden("dm-remove-confirm") shouldBe true
                ui.ev("document.getElementById('dm-contact-status').getAttribute('role')") shouldBe "group"
                ui.ev("document.getElementById('dm-contact-status').getAttribute('aria-labelledby')") shouldBe
                    "dm-contact-status-text"
            }
        }

        test("a contact that is not accepted shows Accept; quarantine text only with quarantined messages")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.open(PEER_A)
                    ui.waitFor("quarantine text") {
                        ui.text("dm-contact-status-text") == "Not a contact - inbound messages are quarantined."
                    }
                    ui.hidden("dm-accept-button") shouldBe false
                    ui.hidden("dm-remove-button") shouldBe true
                    // PEER_D has no history at all: the plain request-check text
                    ui.open(PEER_D)
                    ui.waitFor("request check text") {
                        ui.text("dm-contact-status-text") ==
                            "Not a contact - new messages from this person go through the request check."
                    }
                    ui.hidden("dm-accept-button") shouldBe false
                }
            }

        test("Remove opens the confirmation with focus on Cancel; Escape closes it without a request")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.openAcceptedA()
                    ui.click("#dm-remove-button")
                    ui.hidden("dm-remove-confirm") shouldBe false
                    ui.activeId() shouldBe "dm-remove-cancel"
                    ui.ev("document.getElementById('dm-remove-confirm').getAttribute('role')") shouldBe "group"
                    ui.text("dm-remove-confirm-text") shouldContain "They are not notified."
                    ui.escape()
                    ui.hidden("dm-remove-confirm") shouldBe true
                    ui.activeId() shouldBe "dm-remove-button"
                    ui.click("#dm-remove-button")
                    ui.click("#dm-remove-cancel")
                    ui.hidden("dm-remove-confirm") shouldBe true
                    ui.activeId() shouldBe "dm-remove-button"
                    ui.node.contentTypes.size shouldBe 0
                    ui.node.acceptedA shouldBe true
                }
            }

        test("confirming sends a JSON POST, then shows the status, the Accept button with focus, and reloads")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.openAcceptedA()
                    ui.click("#dm-remove-button")
                    ui.click("#dm-remove-confirm-button")
                    ui.waitFor("removed") { ui.status() == "Contact removed." }
                    ui.node.contentTypes
                        .single()
                        .first shouldBe "/api/dm/$PEER_A/remove"
                    ui.node.contentTypes
                        .single()
                        .second!! shouldContain "application/json"
                    ui.hidden("dm-remove-confirm") shouldBe true
                    ui.hidden("dm-accept-button") shouldBe false
                    ui.hidden("dm-remove-button") shouldBe true
                    ui.activeId() shouldBe "dm-accept-button"
                    ui.waitFor("status text") {
                        ui.text("dm-contact-status-text") == "Not a contact - inbound messages are quarantined."
                    }
                    // history stays
                    ui.count(".dm-message-item") shouldBe 3
                    // and a new Accept goes back to "Accepted contact" with focus on Remove contact
                    ui.click("#dm-accept-button")
                    ui.waitFor("accepted again") { ui.text("dm-contact-status-text") == "Accepted contact" }
                    ui.status() shouldBe "Contact accepted."
                    ui.activeId() shouldBe "dm-remove-button"
                }
            }

        test("a failing removal keeps the confirmation open, shows the error as text, and focuses Cancel")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.node.removeStatus = 500
                    ui.openAcceptedA()
                    ui.click("#dm-remove-button")
                    ui.click("#dm-remove-confirm-button")
                    ui.waitFor("error") { ui.status().startsWith("failed to remove contact:") }
                    ui.status() shouldBe "failed to remove contact: <img src=x onerror=alert(1)>"
                    // plain text, never markup
                    ui.count("#dm-compose-status img") shouldBe 0
                    ui.hidden("dm-remove-confirm") shouldBe false
                    ui.disabled("dm-remove-cancel") shouldBe false
                    ui.disabled("dm-remove-confirm-button") shouldBe false
                    ui.activeId() shouldBe "dm-remove-cancel"
                    ui.text("dm-contact-status-text") shouldBe "Accepted contact"
                    ui.node.acceptedA shouldBe true
                }
            }

        test("while the request runs both buttons are disabled and a repeated click sends nothing more")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.openAcceptedA()
                    ui.node.gate = CountDownLatch(1)
                    ui.click("#dm-remove-button")
                    ui.click("#dm-remove-confirm-button")
                    ui.waitFor("request") { ui.node.contentTypes.size == 1 }
                    ui.disabled("dm-remove-cancel") shouldBe true
                    ui.disabled("dm-remove-confirm-button") shouldBe true
                    ui.click("#dm-remove-confirm-button")
                    ui.node.contentTypes.size shouldBe 1
                    ui.node.gate!!.countDown()
                    ui.waitFor("removed") { ui.status() == "Contact removed." }
                }
            }

        test("the button is disabled while a forward is active; a peer change closes an open confirmation")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.openAcceptedA()
                    ui.disabled("dm-remove-button") shouldBe false
                    ui.click("#dm-remove-button")
                    ui.hidden("dm-remove-confirm") shouldBe false
                    ui.open(PEER_B)
                    ui.hidden("dm-remove-confirm") shouldBe true
                    // forward mode: A is the source, B the target; the page now sits on B
                    ui.node.acceptedA = false
                    ui.startForward()
                    ui.ev("currentPeerHex") shouldBe PEER_B
                    ui.disabled("dm-remove-button") shouldBe true
                    ui.click("#dm-forward-cancel")
                    ui.disabled("dm-remove-button") shouldBe false
                }
            }

        test("an accepted peer without history is a contact; accept and remove stick; uppercase input works")
            .config(timeout = 90.seconds) {
                withDmUi { ui ->
                    ui.node.acceptedD = true
                    ui.open(PEER_D.uppercase())
                    ui.waitFor("accepted status") { ui.text("dm-contact-status-text") == "Accepted contact" }
                    ui.hidden("dm-remove-button") shouldBe false
                    ui.hidden("dm-accept-button") shouldBe true
                    ui.click("#dm-remove-button")
                    ui.click("#dm-remove-confirm-button")
                    ui.waitFor("removed") { ui.status() == "Contact removed." }
                    ui.node.acceptedD shouldBe false
                    ui.waitFor("not a contact") {
                        ui.text("dm-contact-status-text").startsWith("Not a contact")
                    }
                    // accepting an empty conversation stays accepted after the list reload
                    ui.click("#dm-accept-button")
                    ui.waitFor("accepted") { ui.status() == "Contact accepted." }
                    ui.client.waitForBackgroundJavaScript(1000)
                    ui.text("dm-contact-status-text") shouldBe "Accepted contact"
                    ui.hidden("dm-remove-button") shouldBe false
                }
            }
    })
