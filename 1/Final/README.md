# Secure Demo Login (Spring Boot)

A small, single-instance demonstration of password + TOTP authentication. It uses no database. User accounts and brute-force counters live in process memory and are erased when the application stops.

## Requirements
- JDK 21
- VS Code with the Extension Pack for Java (recommended)
- Maven Wrapper included in this project

## Run
Open this folder in VS Code, then run from the integrated terminal:

**Windows PowerShell**
```powershell
.\mvnw.cmd spring-boot:run
```

**macOS / Linux**
```bash
./mvnw spring-boot:run
```

Open http://localhost:8080.

## Account setup
1. Select **Create account**. Usernames may contain letters, digits, `_`, `.`, and `-`.
2. Choose a password of 12–128 characters. BCrypt only processes up to 72 UTF-8 bytes; longer byte sequences are rejected by the server.
3. Add the displayed Base32 secret to an authenticator app as a time-based (TOTP) account, 6 digits, 30-second period.
4. Enter the current six-digit code to activate the account.
5. Sign in with the password, then complete the TOTP challenge.

The secret is displayed once at registration. Keep it private. This basic UI displays the manual secret rather than generating a QR code.

## Security behaviour
- BCrypt cost factor 12.
- RFC 6238-style HMAC-SHA1 TOTP, 6 digits, 30-second time step, ±1 step clock tolerance.
- A successfully accepted TOTP time step cannot be reused.
- Five failed password/TOTP attempts for the same username + source IP, or across all usernames from the same source IP, trigger a 30-second lockout. Further failures increase the lockout exponentially, capped at 15 minutes. A successful complete login clears the counter.
- Server-managed session, 15-minute inactivity timeout, HttpOnly and SameSite=Lax session cookie.
- CSRF protection is enabled; the frontend obtains a CSRF token and sends it on POST requests.

## Important limitations
This is a local/demo architecture, not a production identity system. In-memory accounts and lockouts disappear on restart, and a single-instance limiter can be bypassed by distributing requests across instances. Account+IP throttling can also be affected by shared IP addresses. Use HTTPS, set `SESSION_COOKIE_SECURE=true`, protect secrets, add monitoring and consider durable shared rate limiting before exposing it to the public internet. TOTP seed material is held in application memory and is not encrypted at rest because there is no persistent store.
