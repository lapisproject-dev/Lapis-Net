package net.lapisphilosophorum.lapisnet.storage.integrity

import io.kotest.core.spec.style.FunSpec
import io.kotest.matchers.shouldBe

class BlockListCategoryTest :
    FunSpec({
        test("the block list category has its own stable code and mask bit") {
            IntegrityCategory.BLOCK_LIST.code shouldBe 20
            IntegrityCategory.ofCode(20) shouldBe IntegrityCategory.BLOCK_LIST
            IntegrityCategory.BLOCK_LIST.maskBit shouldBe (1 shl 19)
            IntegrityCategory.entries
                .map { it.code }
                .toSet()
                .size shouldBe IntegrityCategory.entries.size
        }
    })
