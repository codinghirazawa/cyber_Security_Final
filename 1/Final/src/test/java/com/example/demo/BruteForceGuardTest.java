package com.example.demo;

import com.example.demo.security.BruteForceGuard;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class BruteForceGuardTest {
    @Test void locksAfterFiveFailuresAndClearsOnSuccess() {
        BruteForceGuard guard = new BruteForceGuard();
        for (int i = 0; i < 4; i++) guard.failure("127.0.0.1:alice");
        assertEquals(0, guard.remainingSeconds("127.0.0.1:alice"));
        guard.failure("127.0.0.1:alice");
        assertTrue(guard.remainingSeconds("127.0.0.1:alice") > 0);
        guard.success("127.0.0.1:alice");
        assertEquals(0, guard.remainingSeconds("127.0.0.1:alice"));
    }
}
