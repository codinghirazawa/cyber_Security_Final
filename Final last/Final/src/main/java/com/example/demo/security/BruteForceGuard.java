package com.example.demo.security;

import org.springframework.stereotype.Component;
import java.time.Duration;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;

@Component
public class BruteForceGuard {
    private static final int MAX_FAILURES = 5;
    private static final Duration BASE_LOCK = Duration.ofSeconds(30);
    private static final Duration MAX_LOCK = Duration.ofMinutes(15);
    private final ConcurrentMap<String, State> states = new ConcurrentHashMap<>();

    public long remainingSeconds(String key) {
        State state = states.get(key);
        if (state == null) return 0;
        synchronized (state) {
            if (state.lockedUntil == null) return 0;
            long remaining = Duration.between(Instant.now(), state.lockedUntil).toSeconds();
            if (remaining <= 0) { state.lockedUntil = null; return 0; }
            return remaining + 1;
        }
    }

    public void failure(String key) {
        State state = states.computeIfAbsent(key, ignored -> new State());
        synchronized (state) {
            state.failures++;
            if (state.failures >= MAX_FAILURES) {
                int exponent = Math.min(state.failures - MAX_FAILURES, 5);
                long seconds = Math.min(BASE_LOCK.toSeconds() * (1L << exponent), MAX_LOCK.toSeconds());
                state.lockedUntil = Instant.now().plusSeconds(seconds);
            }
        }
    }

    public void success(String key) { states.remove(key); }
    private static final class State { private int failures; private Instant lockedUntil; }
}
