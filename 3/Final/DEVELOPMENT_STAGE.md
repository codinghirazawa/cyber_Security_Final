# TOTP + BCrypt password hashing + brute-force protection

This archive is one cumulative development stage based on the supplied project.

## Enabled security features
- TOTP: enabled
- BCrypt password hashing: enabled
- Brute-force guard: enabled

## UI and session behavior
- Existing HTML, CSS, and JavaScript are preserved from the uploaded project.
- No UI redesign or layout changes were made.
- Existing `server.servlet.session.timeout=15m` setting is preserved.
- No new session-timeout implementation was added.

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

## Demo safety
This stage uses BCrypt for password storage.
