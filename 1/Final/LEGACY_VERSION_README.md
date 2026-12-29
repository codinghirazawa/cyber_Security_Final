# Legacy1_BruteForceOnly

Legacy 1: brute-force guard enabled; password hashing and TOTP disabled. Demo only.

## Security profile
- Brute-force protection: enabled (5 failed attempts, escalating lockout).
- Password hashing: DISABLED; plaintext password storage is intentionally insecure and for isolated demo/testing only.
- TOTP: disabled; registration activates the account and login completes after password verification.
- Existing UI: HTML and CSS are unchanged. The JavaScript only switches between the existing screens according to whether TOTP is enabled.
- Session timeout: unchanged from the uploaded project (`server.servlet.session.timeout=15m`). No new timeout behavior is implemented here.

## Run
From the `Final` directory:

```bash
./mvnw spring-boot:run
```

On Windows:

```bat
mvnw.cmd spring-boot:run
```

Open `http://localhost:8080`.

## Important
Legacy 1 deliberately stores plaintext passwords to demonstrate the requested historical security level. Use disposable demo accounts only, never real credentials, and do not deploy it.
