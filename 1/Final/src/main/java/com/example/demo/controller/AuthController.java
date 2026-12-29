package com.example.demo.controller;

import com.example.demo.model.UserAccount;
import com.example.demo.security.BruteForceGuard;
import com.example.demo.service.TotpService;
import com.example.demo.storage.UserStorage;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContext;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.context.SecurityContextRepository;
import org.springframework.security.web.csrf.CsrfToken;
import org.springframework.web.bind.annotation.*;
import org.springframework.beans.factory.annotation.Value;
import java.nio.charset.StandardCharsets;
import java.util.Map;

@RestController
@RequestMapping("/api")
public class AuthController {
    private static final String AUTH_USER = "AUTHENTICATED_USER";
    private static final String PENDING_USER = "PENDING_TOTP_USER";
    private final UserStorage users; private final PasswordEncoder encoder; private final TotpService totp; private final BruteForceGuard guard; private final SecurityContextRepository securityContextRepository; private final boolean passwordHashingEnabled; private final boolean totpEnabled;
    public AuthController(UserStorage users, PasswordEncoder encoder, TotpService totp, BruteForceGuard guard, SecurityContextRepository securityContextRepository, @Value("${app.security.password-hashing:true}") boolean passwordHashingEnabled, @Value("${app.security.totp-enabled:true}") boolean totpEnabled) { this.users=users; this.encoder=encoder; this.totp=totp; this.guard=guard; this.securityContextRepository=securityContextRepository; this.passwordHashingEnabled=passwordHashingEnabled; this.totpEnabled=totpEnabled; }

    @GetMapping("/csrf") public Map<String,String> csrf(CsrfToken token) { return Map.of("token", token.getToken(), "headerName", token.getHeaderName()); }

    @PostMapping("/auth/register") public ResponseEntity<?> register(@Valid @RequestBody RegisterRequest body) {
        String username = body.username().trim();
        if (passwordHashingEnabled && body.password().getBytes(StandardCharsets.UTF_8).length > 72) return ResponseEntity.badRequest().body(Map.of("error", "Password must be at most 72 UTF-8 bytes."));
        if (users.find(username) != null) return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "Unable to create account with those details."));
        String secret = totpEnabled ? totp.newSecret() : "";
        String storedPassword = passwordHashingEnabled ? encoder.encode(body.password()) : body.password();
        UserAccount account = new UserAccount(username, storedPassword, secret);
        if (!totpEnabled) account.activate();
        if (!users.add(account)) return ResponseEntity.status(HttpStatus.CONFLICT).body(Map.of("error", "Unable to create account with those details."));
        if (!totpEnabled) return ResponseEntity.ok(Map.of("totpEnabled", false, "message", "Account created. You can now log in."));
        return ResponseEntity.ok(Map.of("totpEnabled", true, "message", "Scan the QR setup URI or enter the secret in your authenticator app, then activate your account.", "secret", secret, "otpauthUri", totp.provisioningUri("Demo Login", username, secret)));
    }

    @PostMapping("/auth/activate") public ResponseEntity<?> activate(@Valid @RequestBody TotpRequest body) {
        if (!totpEnabled) return ResponseEntity.badRequest().body(Map.of("error", "TOTP is disabled in this demo version."));
        UserAccount account = users.find(body.username());
        if (account == null || account.active()) return ResponseEntity.badRequest().body(Map.of("error", "Unable to activate account."));
        long step = totp.matchingStep(account.totpSecret(), body.code());
        if (step < 0) return ResponseEntity.badRequest().body(Map.of("error", "Invalid authenticator code."));
        account.activate(); return ResponseEntity.ok(Map.of("message", "Account activated. You can now log in."));
    }

    @PostMapping("/auth/login") public ResponseEntity<?> login(@Valid @RequestBody LoginRequest body, HttpServletRequest request, HttpServletResponse response) {
        String key = key(request, body.username()); String ipKey = ipKey(request); long wait = Math.max(guard.remainingSeconds(key), guard.remainingSeconds(ipKey));
        if (wait > 0) return locked(wait);
        UserAccount account = users.find(body.username());
        boolean passwordMatches = account != null && (passwordHashingEnabled ? encoder.matches(body.password(), account.passwordHash()) : java.security.MessageDigest.isEqual(body.password().getBytes(StandardCharsets.UTF_8), account.passwordHash().getBytes(StandardCharsets.UTF_8)));
        boolean valid = account != null && account.active() && passwordMatches;
        if (!valid) { guard.failure(key); guard.failure(ipKey); return ResponseEntity.status(401).body(Map.of("error", "Invalid username or password.")); }
        HttpSession loginSession = request.getSession(true); request.changeSessionId();
        if (totpEnabled) {
            loginSession.setAttribute(PENDING_USER, account.username());
            return ResponseEntity.ok(Map.of("requiresTotp", true, "message", "Enter the current code from your authenticator app."));
        }
        guard.success(key); guard.success(ipKey);
        loginSession.setAttribute(AUTH_USER, account.username());
        saveAuthenticatedContext(account.username(), request, response);
        return ResponseEntity.ok(Map.of("requiresTotp", false, "authenticated", true, "username", account.username()));
    }

    @PostMapping("/auth/totp") public ResponseEntity<?> verifyTotp(@Valid @RequestBody TotpOnlyRequest body, HttpServletRequest request, HttpServletResponse response) {
        if (!totpEnabled) return ResponseEntity.badRequest().body(Map.of("error", "TOTP is disabled in this demo version."));
        HttpSession session = request.getSession(false); String username = session == null ? null : (String) session.getAttribute(PENDING_USER);
        if (username == null) return ResponseEntity.status(401).body(Map.of("error", "Login has expired. Start again."));
        String key = key(request, username); String ipKey = ipKey(request); long wait = Math.max(guard.remainingSeconds(key), guard.remainingSeconds(ipKey)); if (wait > 0) return locked(wait);
        UserAccount account = users.find(username); long step = account == null ? -1 : totp.matchingStep(account.totpSecret(), body.code());
        if (account == null || step < 0 || !account.acceptTotpStep(step)) { guard.failure(key); guard.failure(ipKey); return ResponseEntity.status(401).body(Map.of("error", "Invalid authenticator code.")); }
        guard.success(key); guard.success(ipKey); session.removeAttribute(PENDING_USER); session.setAttribute(AUTH_USER, username);
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new UsernamePasswordAuthenticationToken(username, null, java.util.List.of(new SimpleGrantedAuthority("ROLE_USER"))));
        SecurityContextHolder.setContext(context); securityContextRepository.saveContext(context, request, response);
        return ResponseEntity.ok(Map.of("authenticated", true, "username", username));
    }

    @GetMapping("/me") public ResponseEntity<?> me(HttpServletRequest request) {
        HttpSession session=request.getSession(false); String username=session == null ? null : (String)session.getAttribute(AUTH_USER);
        return username == null ? ResponseEntity.status(401).body(Map.of("error","Not authenticated.")) : ResponseEntity.ok(Map.of("authenticated",true,"username",username));
    }

    @PostMapping("/auth/logout") public ResponseEntity<?> logout(HttpServletRequest request) {
        HttpSession session=request.getSession(false); if (session != null) session.invalidate();
        SecurityContextHolder.clearContext();
        return ResponseEntity.ok(Map.of("message","Logged out."));
    }

    private void saveAuthenticatedContext(String username, HttpServletRequest request, HttpServletResponse response) {
        SecurityContext context = SecurityContextHolder.createEmptyContext();
        context.setAuthentication(new UsernamePasswordAuthenticationToken(username, null, java.util.List.of(new SimpleGrantedAuthority("ROLE_USER"))));
        SecurityContextHolder.setContext(context);
        securityContextRepository.saveContext(context, request, response);
    }

    private ResponseEntity<Map<String,Object>> locked(long seconds) { return ResponseEntity.status(429).body(Map.of("error","Too many failed attempts. Try again later.","retryAfterSeconds",seconds)); }
    private String key(HttpServletRequest request, String username) { return "account:" + request.getRemoteAddr() + ":" + username.trim().toLowerCase(java.util.Locale.ROOT); }
    private String ipKey(HttpServletRequest request) { return "ip:" + request.getRemoteAddr(); }

    public record RegisterRequest(@NotBlank @Size(min=3,max=32) @Pattern(regexp="[A-Za-z0-9_.-]+") String username, @NotBlank @Size(min=12,max=128) String password) {}
    public record LoginRequest(@NotBlank String username, @NotBlank String password) {}
    public record TotpRequest(@NotBlank String username, @NotBlank @Pattern(regexp="\\d{6}") String code) {}
    public record TotpOnlyRequest(@NotBlank @Pattern(regexp="\\d{6}") String code) {}
}
