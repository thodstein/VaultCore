package com.thodstein.vaultcore

import com.thodstein.vaultcore.util.PasswordStrength
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class PasswordStrengthTest {
    @Test
    fun weakAndStrongPasswordsScoreDifferently() {
        val weak = PasswordStrength.estimate("password")
        val medium = PasswordStrength.estimate("Tr0ub4dor&3")
        val strong = PasswordStrength.estimate("j4N!qZ9#vK2@wX7\$pL5&mB8*")
        assertTrue(weak.score <= 1)
        assertTrue(strong.score >= 3)
        assertTrue(strong.entropyBits > medium.entropyBits)
        assertTrue(medium.score >= weak.score)
    }

    @Test
    fun repeatedAndSequentialPasswordsArePenalized() {
        val repeated = PasswordStrength.estimate("aaaaaaaaaaaa")
        val sequence = PasswordStrength.estimate("qwerty123456")
        assertTrue(repeated.score <= 1)
        assertTrue(sequence.score <= 1)
    }

    @Test
    fun emptyPasswordScoresZero() {
        val r = PasswordStrength.estimate("")
        assertEquals(0, r.score)
        assertEquals(0.0, r.entropyBits, 0.0001)
    }
}
