package com.example.demo.model;

import java.util.concurrent.atomic.AtomicLong;

public final class UserAccount {
    private final String username;
    private final String passwordHash;
    private final String totpSecret;
    private volatile boolean active;
    private final AtomicLong lastAcceptedTotpStep = new AtomicLong(-1);

    public UserAccount(String username, String passwordHash, String totpSecret) {
        this.username = username;
        this.passwordHash = passwordHash;
        this.totpSecret = totpSecret;
    }
    public String username() { return username; }
    public String passwordHash() { return passwordHash; }
    public String totpSecret() { return totpSecret; }
    public boolean active() { return active; }
    public void activate() { this.active = true; }
    public boolean acceptTotpStep(long step) {
        long previous;
        do {
            previous = lastAcceptedTotpStep.get();
            if (step <= previous) return false;
        } while (!lastAcceptedTotpStep.compareAndSet(previous, step));
        return true;
    }
}
