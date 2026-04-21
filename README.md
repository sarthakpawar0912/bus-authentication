# 🔐 Bus Ticket Booking System — Authentication Guide (Interview Cheat Sheet)

> **📋 Purpose:** Everything you need to answer interview questions about authentication in this project — in order, with reasoning, code snippets, and a prepared Q&A section at the end.

> **Short answer in one sentence:**
> *"We use **HTTP Basic Authentication** for the REST API (`/api/**`) with **stateless sessions**, and **Form Login** for the browser-facing Thymeleaf pages. Both are managed by **Spring Security 6** using two separate `SecurityFilterChain` beans."*

---

## 📑 Contents

1. [What authentication did we use?](#1-what-authentication-did-we-use)
2. [Why these choices? (design decisions)](#2-why-these-choices-design-decisions)
3. [How it's implemented — backend side](#3-how-its-implemented--backend-side)
4. [How it's implemented — frontend side](#4-how-its-implemented--frontend-side)
5. [Where credentials live (env vars, not code)](#5-where-credentials-live-env-vars-not-code)
6. [Request flow (step-by-step)](#6-request-flow-step-by-step)
7. [CSRF & CORS — why and how](#7-csrf--cors--why-and-how)
8. [Security Hotspot review (CSRF disabled reasoning)](#8-security-hotspot-review-csrf-disabled-reasoning)
9. [What we did NOT use (and why)](#9-what-we-did-not-use-and-why)
10. [Interview Q&A (25 ready answers)](#10-interview-qa-25-ready-answers)

---

## 1. What authentication did we use?

Two complementary mechanisms, both built on **Spring Security 6**:

| Path | Auth Mechanism | Session Policy | Used By |
|---|---|---|---|
| `/api/**` (REST endpoints) | **HTTP Basic** | **STATELESS** (no session) | Frontend's `RestTemplate`, Postman, curl |
| `/**` (everything else) | **Form Login** at `/login` | Stateful (JSESSIONID cookie) | Browser users viewing Thymeleaf pages |

Each mechanism is wired in a **separate `SecurityFilterChain` bean** — see Section 3.

**Credentials** are stored via Spring Security's **in-memory user** (`InMemoryUserDetailsManager`) and driven by environment variables (see Section 5).

---

## 2. Why these choices? (design decisions)

| Option Considered | Why Chosen / Rejected |
|---|---|
| ❌ No auth (just `permitAll()`) | Original state. Anyone could read/write customers, bookings, payments. **Unacceptable.** |
| ✅ **HTTP Basic on `/api/**`** | Simplest correct mechanism. Zero DB schema changes. Spring's in-memory user works out of the box. Matches service-to-service REST pattern. |
| ❌ JWT (bearer tokens) | Much more infrastructure — token issuer, refresh tokens, signing keys. Not justified for an academic/internal project. Kept as a future enhancement. |
| ❌ OAuth2 / OpenID Connect | Massive overkill for a single-tenant app. Needs an identity provider. |
| ❌ Session cookies across services | Frontend and backend are separate apps. Sharing a session cookie between them would require a common domain + JSESSIONID forwarding. Complex + fragile. |
| ✅ **Form Login on view pages** | Browser users need interactive login. Form login + CSRF is the standard Spring Boot pattern. |
| ❌ Single `SecurityFilterChain` for both | `httpBasic()` + `formLogin()` in one chain has conflicting `AuthenticationEntryPoint` behavior — `/api/**` would redirect to `/login` (HTML) instead of returning `401`. Forced us to split. |
| ✅ **STATELESS policy on `/api/**`** | Every API call re-authenticates. No session cookie → no CSRF surface → no cookie-sharing complexity between frontend and backend. |

**Summary of design rationale:**
> *"We have two client types — a browser (stateful, needs form login) and a RestTemplate (stateless, needs to be authenticated programmatically). Giving each one its own filter chain is cleaner than forcing a single chain to handle both."*

---

## 3. How it's implemented — backend side

File: `backend/src/main/java/com/busticketbookingsystem/config/SecurityConfig.java`

### 3.1 Two `SecurityFilterChain` beans

```java
@Configuration
public class SecurityConfig {

    @Value("${app.cors.allowed-origins:http://localhost:8081}")
    private String allowedOrigins;

    // ─────────────────── Chain 1 — REST API ───────────────────
    @Bean
    @Order(1)   // Checked first. Only matches /api/**
    public SecurityFilterChain apiSecurityFilterChain(HttpSecurity http) throws Exception {
        http
            .securityMatcher("/api/**")
            .cors(Customizer.withDefaults())
            .csrf(csrf -> csrf.disable())   // Safe — see Section 8
            .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
            .httpBasic(Customizer.withDefaults())
            .sessionManagement(sm -> sm.sessionCreationPolicy(SessionCreationPolicy.STATELESS));
        return http.build();
    }

    // ─────────────────── Chain 2 — Browser Views ──────────────
    @Bean
    @Order(2)   // Fallback chain — catches everything not matched by chain 1
    public SecurityFilterChain webSecurityFilterChain(HttpSecurity http) throws Exception {
        http
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/login", "/css/**", "/images/**",
                                 "/swagger-ui/**", "/v3/api-docs/**").permitAll()
                .anyRequest().authenticated())
            .formLogin(form -> form.loginPage("/login").defaultSuccessUrl("/", true).permitAll())
            .logout(Customizer.withDefaults());
        return http.build();
    }

    // ─────────────────── CORS Bean ────────────────────────────
    @Bean
    public CorsConfigurationSource corsConfigurationSource() {
        CorsConfiguration config = new CorsConfiguration();
        config.setAllowedOrigins(Arrays.stream(allowedOrigins.split(","))
                .map(String::trim).filter(s -> !s.isEmpty()).toList());
        config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
        config.setAllowedHeaders(List.of("*"));
        config.setAllowCredentials(true);
        UrlBasedCorsConfigurationSource source = new UrlBasedCorsConfigurationSource();
        source.registerCorsConfiguration("/api/**", config);
        return source;
    }
}
```

### 3.2 In-memory user (Spring auto-config)

We don't define a `UserDetailsService` manually. Spring Boot's `UserDetailsServiceAutoConfiguration` creates an `InMemoryUserDetailsManager` from `application.properties`:

```properties
spring.security.user.name=${APP_ADMIN_USER:admin}
spring.security.user.password=${APP_ADMIN_PASSWORD:admin1234}
spring.security.user.roles=ADMIN
```

**One user, one role (`ROLE_ADMIN`), no DB table, no bcrypt hashing** — Spring uses `{noop}` prefix by default for the in-memory password (plain-text, OK for this project, NOT for production).

### 3.3 The filter chain order

When a request hits the backend, Spring Security runs through filter chains in `@Order`:

```
Request to /api/trips
   │
   ▼
Chain 1 (@Order(1), securityMatcher /api/**)  ◄── MATCHES
   │
   ├─ CorsFilter              (validates Origin header)
   ├─ BasicAuthenticationFilter  (decodes Authorization: Basic)
   ├─ AuthorizationFilter     (enforces .authenticated())
   └─ DispatcherServlet       (routes to controller)

Request to /view/customers
   │
   ▼
Chain 1 (no match — /view/customers isn't /api/**)
   │
   ▼
Chain 2 (@Order(2), no securityMatcher = matches all)  ◄── MATCHES
   │
   ├─ CsrfFilter              (validates _csrf token)
   ├─ UsernamePasswordAuthenticationFilter
   ├─ AuthorizationFilter
   └─ DispatcherServlet
```

---

## 4. How it's implemented — frontend side

The frontend is a **separate Spring Boot app**. It acts as both:
- **A client** to the backend (uses `RestTemplate` to call `/api/**`)
- **A server** to the browser (serves Thymeleaf HTML)

### 4.1 Outbound authentication (frontend → backend)

File: `frontend/src/main/java/com/busfrontend/config/RestClientConfig.java`

```java
@Configuration
public class RestClientConfig {

    @Value("${backend.username:}")  private String backendUsername;
    @Value("${backend.password:}")  private String backendPassword;

    @Bean
    public RestTemplate restTemplate(RestTemplateBuilder builder) {
        // Disable redirect following — if the backend returns 302 (e.g. auth fail),
        // we want to surface it, not silently follow it to the /login HTML page.
        SimpleClientHttpRequestFactory factory = new SimpleClientHttpRequestFactory() {
            @Override
            protected void prepareConnection(HttpURLConnection c, String method) throws IOException {
                super.prepareConnection(c, method);
                c.setInstanceFollowRedirects(false);
            }
        };

        RestTemplateBuilder b = builder
            .requestFactory(() -> factory)
            .setConnectTimeout(Duration.ofMillis(3000))
            .setReadTimeout(Duration.ofMillis(15000));

        // Attach HTTP Basic auth to every outbound request
        if (!backendUsername.isBlank() && !backendPassword.isBlank()) {
            b = b.basicAuthentication(backendUsername, backendPassword);
        }
        return b.build();
    }
}
```

**What `basicAuthentication(user, pwd)` does internally:**
- Registers a `BasicAuthenticationInterceptor` on the `RestTemplate`.
- Before every outbound request, adds the header:
  ```
  Authorization: Basic base64(username:password)
  ```

### 4.2 Frontend's own security

The frontend itself has **no custom `SecurityConfig`** — it relies on Spring Boot's auto-configured security. When a user visits a page like `/view/customers`, Spring redirects to `/login` (also on the frontend). The frontend has its own `LoginController` / Thymeleaf login form.

**Important:** the frontend's login creds **are not used for backend calls**. Those are two separate auth contexts:
- Browser → Frontend: form login against frontend's own (or shared) user store
- Frontend → Backend: HTTP Basic using `BACKEND_USER` / `BACKEND_PASSWORD` env vars

---

## 5. Where credentials live (env vars, not code)

**Round 4 security hardening** removed the hardcoded `admin123` password. Now:

### Backend `application.properties`
```properties
spring.security.user.name=${APP_ADMIN_USER:admin}
spring.security.user.password=${APP_ADMIN_PASSWORD:admin1234}
spring.security.user.roles=ADMIN
app.cors.allowed-origins=${APP_CORS_ORIGINS:http://localhost:8081}
```

### Frontend `application.properties`
```properties
backend.base-url=${BACKEND_BASE_URL:http://localhost:8080}
backend.username=${BACKEND_USER:admin}
backend.password=${BACKEND_PASSWORD:admin1234}
```

**Frontend password MUST match backend password.** If they drift, every API call returns 401.

**Production setup:**
```powershell
$env:APP_ADMIN_PASSWORD = "Str0ng!RealPassword"    # backend
$env:BACKEND_PASSWORD   = "Str0ng!RealPassword"    # frontend — same value
```

### Why env vars, not `application.properties`?
- `.properties` files get committed to git → credentials leak.
- Env vars per-environment → dev/staging/prod can differ without code changes.
- Standard **12-Factor App** principle.

---

## 6. Request flow (step-by-step)

### A user books a seat. Here's every auth touchpoint:

```
1. User (Browser) → GET http://localhost:8081/view/bookings
   │  (no cookie yet)
   ▼
2. Frontend's webSecurity (Spring Boot default)
   │  → 302 redirect to /login
   ▼
3. User submits login form with admin / admin1234
   │  → POST /login (with _csrf token)
   ▼
4. Frontend authenticates → JSESSIONID cookie set
   │  → redirect to /view/bookings
   ▼
5. Frontend's BookingViewController.listAvailableTrips()
   │  → Calls bookingApiClient.getByTrip() which uses RestTemplate
   ▼
6. RestTemplate adds header: Authorization: Basic YWRtaW46YWRtaW4xMjM0
   │  → GET http://localhost:8080/api/trips
   ▼
7. Backend's CorsFilter
   │  → validates Origin: http://localhost:8081 against allowlist ✓
   ▼
8. Backend's BasicAuthenticationFilter
   │  → decodes base64, validates against InMemoryUserDetailsManager ✓
   ▼
9. Backend's AuthorizationFilter
   │  → /api/** requires authenticated() ✓
   ▼
10. Backend's TripController returns JSON
    │  → 200 OK + List<TripDTO>
    ▼
11. Frontend receives JSON, renders Thymeleaf template
    │  → HTML back to browser

Key point: step 4 (browser session) and step 6 (basic auth) are INDEPENDENT.
They serve different auth contexts.
```

---

## 7. CSRF & CORS — why and how

### 7.1 CSRF (Cross-Site Request Forgery)

| Chain | CSRF Status | Reason |
|---|---|---|
| `/api/**` | **Disabled** | Stateless + no cookie → no CSRF surface. Also: REST clients (RestTemplate, curl, Postman) don't fetch CSRF tokens. |
| Everything else | **Enabled** | Browser form submissions rely on CSRF tokens to prevent forged state-changing requests. |

CSRF token in Thymeleaf form (the login page):
```html
<form action="/login" method="post">
    <input type="hidden" name="_csrf" value="bmA8KiT7k-Dlt..."/>
    ...
</form>
```

### 7.2 CORS (Cross-Origin Resource Sharing)

Only applied to `/api/**` (browsers enforce CORS, and only the API is browser-callable from cross-origin JavaScript — future-proofing).

```java
config.setAllowedOrigins(...parsed from APP_CORS_ORIGINS...);  // e.g. "http://localhost:8081"
config.setAllowedMethods(List.of("GET", "POST", "PUT", "DELETE", "OPTIONS"));
config.setAllowedHeaders(List.of("*"));
config.setAllowCredentials(true);  // allows the Authorization header to pass through
```

**Why `allowCredentials=true`?** Because our frontend sends `Authorization: Basic ...` which counts as a credential. Without this, browsers would strip the header.

---

## 8. Security Hotspot review (CSRF disabled reasoning)

SonarQube flags `.csrf(csrf -> csrf.disable())` as a **security hotspot** (rule `java:S4502`). We reviewed it and marked it **Safe** with this justification:

> **Safe:** The `/api/**` chain uses `SessionCreationPolicy.STATELESS` (no `JSESSIONID` cookie), HTTP Basic auth (browsers do NOT auto-send the `Authorization` header cross-origin), and CORS restricted to `APP_CORS_ORIGINS` allowlist. A CSRF attack requires the browser to auto-attach a credential to a forged request — none of our auth mechanisms qualify. Form-login views remain CSRF-protected under the separate `webSecurityFilterChain`.

Inline comment in the code:
```java
// CSRF disabled is SAFE here: stateless session (no JSESSIONID cookie),
// HTTP Basic auth (Authorization header is NOT auto-sent cross-origin
// by browsers), and CORS restricted to an explicit origin allowlist.
// A CSRF attack requires the browser to auto-attach a credential —
// none of our auth mechanisms qualify.
.csrf(csrf -> csrf.disable())
```

---

## 9. What we did NOT use (and why)

| Alternative | Why Not |
|---|---|
| **JWT / Bearer Tokens** | Requires token signing keys, refresh-token logic, issuer service. Overkill for single-tenant. **Future work.** |
| **OAuth2 / OIDC** | Needs an identity provider (Keycloak, Auth0, Google). Academic project doesn't justify it. |
| **LDAP / AD authentication** | No directory server in our dev environment. |
| **Database-backed users (`UserDetailsService`)** | We don't need user signup — one admin is enough. Adding a `users` table would be scope creep. |
| **API keys (custom `X-API-Key` header)** | Rolling our own is weaker than HTTP Basic. Spring supports Basic natively with zero boilerplate. |
| **Mutual TLS (mTLS)** | Requires certificate infrastructure. Massive over-engineering for this. |
| **Spring Session + Redis for distributed sessions** | Our frontend doesn't need to share sessions with the backend — they're completely decoupled via HTTP Basic. |

---

## 10. Interview Q&A (25 ready answers)

### Basics

**Q1. What authentication mechanism did you use?**
HTTP Basic Authentication for the REST API (`/api/**`), and Form Login for browser-facing Thymeleaf pages. Both managed by Spring Security 6 with two separate `SecurityFilterChain` beans.

**Q2. Why two filter chains?**
Because the REST API is stateless (no session cookie, basic auth) and the web pages are stateful (session cookie, form login). A single chain can only have one `AuthenticationEntryPoint` — splitting them lets each have its own natural behavior.

**Q3. What is HTTP Basic auth?**
A header-based auth mechanism: the client sends `Authorization: Basic <base64(username:password)>` on every request. The server decodes, validates against a user store, allows or rejects.

**Q4. Is HTTP Basic secure?**
Only over HTTPS. Over plain HTTP the credentials are trivially decodable. Base64 is encoding, not encryption. For production, always terminate TLS at a reverse proxy.

**Q5. Where are user credentials stored?**
In Spring's `InMemoryUserDetailsManager`, populated from `application.properties` which read env vars `APP_ADMIN_USER` and `APP_ADMIN_PASSWORD`. No database.

### Implementation

**Q6. Walk me through `SecurityConfig.java`.**
Two `@Bean SecurityFilterChain`s. `@Order(1)` with `securityMatcher("/api/**")` uses `httpBasic()`, `STATELESS` session, CSRF disabled. `@Order(2)` no matcher (catches everything else) uses `formLogin()` + CSRF on. Plus a `CorsConfigurationSource` bean applied only to `/api/**`.

**Q7. What does `@Order(1)` mean?**
When there are multiple `SecurityFilterChain` beans, Spring evaluates them in order. The first one whose `securityMatcher` matches the request handles it. `@Order(1)` runs before `@Order(2)`.

**Q8. What's `SessionCreationPolicy.STATELESS`?**
Spring won't create an HTTP session, won't set a `JSESSIONID` cookie, and won't rely on a session for authentication. Every request is authenticated from scratch via its `Authorization` header.

**Q9. How does the frontend send credentials to the backend?**
`RestTemplate` is configured with `.basicAuthentication(user, pwd)` in `RestClientConfig`. This registers a `BasicAuthenticationInterceptor` that adds `Authorization: Basic ...` to every outbound request.

**Q10. Why disable CSRF on `/api/**`?**
CSRF attacks exploit browsers auto-attaching session cookies to forged requests. Our REST chain has no cookie (stateless) and uses HTTP Basic which browsers don't auto-send cross-origin. So there's nothing for CSRF to attack. Safe to disable.

### Design Decisions

**Q11. Why not JWT?**
JWT adds token-signing infrastructure, refresh-token logic, and a login endpoint that mints tokens. Much more work than HTTP Basic for no benefit in a single-tenant system. We flagged it as a future enhancement for production scaling.

**Q12. Why not OAuth2?**
OAuth2 requires an identity provider (Keycloak, Google, etc.). Massive over-engineering for an academic project. Good for public-facing multi-tenant apps — not for ours.

**Q13. Can multiple users log in?**
In the current setup, no — we have one admin user. The system is single-tenant. To support multiple users, we'd replace `InMemoryUserDetailsManager` with a DB-backed `UserDetailsService` + bcrypt-hashed passwords.

**Q14. What's the difference between authentication and authorization?**
**Authentication** = proving who you are (HTTP Basic validates `admin` is really `admin`). **Authorization** = what you're allowed to do (`.authenticated()`, `hasRole("ADMIN")`).

**Q15. Do you have role-based access control?**
Yes — the admin user has `ROLE_ADMIN`. Currently every endpoint requires `authenticated()` — we'd add `hasRole("ADMIN")` or `hasAuthority("READ_PAYMENTS")` for finer control in production.

### Security Hardening

**Q16. Why did you remove the hardcoded password?**
Original code had `spring.security.user.password=admin123` in `application.properties`. Anyone with repo access could see it. Round 4 hardening changed it to `${APP_ADMIN_PASSWORD:admin1234}` — defaults in dev, env-var-driven in prod.

**Q17. What's the Round 4 security hardening?**
Replacing the single open `/api/**` chain with two chains, moving credentials to env vars, adding CORS config, enforcing authentication on `/api/**`, and updating the frontend's `RestTemplate` with basic auth. Reduced 6 security risks to 0.

**Q18. What did SonarQube flag about your security code?**
One hotspot: `csrf.disable()` on the REST chain (rule `java:S4502`). We reviewed it and marked it **Safe** with written justification — stateless + HTTP Basic + CORS allowlist means no CSRF surface.

**Q19. How do you handle CORS?**
`CorsConfigurationSource` bean restricted to `/api/**`. Allows only the frontend origin (`APP_CORS_ORIGINS` env var). Allowed methods: GET/POST/PUT/DELETE/OPTIONS. `allowCredentials=true` so the `Authorization` header passes through.

**Q20. What happens if the frontend's `BACKEND_PASSWORD` doesn't match the backend's `APP_ADMIN_PASSWORD`?**
Every API call returns `401 Unauthorized`. Our updated `OperationExecutor` in the Member Explorer detects this and shows a clear error: *"Authentication failed. Verify BACKEND_USER / BACKEND_PASSWORD..."*

### Edge Cases

**Q21. What about CSRF on POST to `/api/**`?**
Not needed. Our REST chain is stateless — no cookie for a CSRF attack to hijack. A forged cross-origin `POST /api/bookings` from `evil.com` would be blocked by CORS (origin not in allowlist) before it even reaches auth.

**Q22. How do you test authentication?**
Two patterns:
- **Unit/slice tests** (`@WebMvcTest`): add `@AutoConfigureMockMvc(addFilters = false)` to skip the filter chain since these tests check controller logic.
- **Security test** (`HomePageControllerTest`): imports real `SecurityConfig` via `@Import` to verify anonymous users get redirected to `/login`.

**Q23. What if someone captures your `Authorization: Basic` header?**
They can replay it. That's why HTTP Basic MUST run over HTTPS — TLS prevents the header from being captured in transit. In production we'd also add IP allowlisting + rate limiting as defense in depth.

**Q24. How do you log out a user?**
Browser users: `POST /logout` invalidates their session (Spring Security's default `LogoutFilter` handles this). REST clients: there's nothing to log out — the session is stateless. The next request simply omits the `Authorization` header and gets rejected.

**Q25. How would you migrate to JWT later?**
Add a new `/api/auth/login` endpoint that accepts credentials and returns a signed JWT. Replace `httpBasic()` with a custom `JwtAuthenticationFilter` in the `/api/**` chain. Frontend's `RestTemplate` would switch from `basicAuthentication(...)` to adding `Authorization: Bearer <token>` after calling `/api/auth/login` once. The filter chain structure stays the same — only the authentication mechanism changes.

---

## ⚡ 30-Second Interview Pitch (memorize this)

> *"We used HTTP Basic Authentication for our REST API and Form Login for the browser-facing pages, both managed by Spring Security 6 with two separate `SecurityFilterChain` beans — one `@Order(1)` for `/api/**` with stateless sessions and basic auth, another `@Order(2)` for `/login` and view pages with CSRF and form login. Credentials come from environment variables, not hardcoded. The frontend's `RestTemplate` is configured with a `BasicAuthenticationInterceptor` that adds `Authorization: Basic` to every outbound request. CSRF is disabled only on the REST chain, which is safe because stateless + Basic + CORS allowlist means no CSRF surface. SonarQube flagged that and we marked it safe with written justification."*

---

## 📂 Related Files to Show the Interviewer

If they ask for code:

| File | What It Shows |
|---|---|
| `backend/src/main/java/.../config/SecurityConfig.java` | Both `SecurityFilterChain` beans + CORS config |
| `backend/src/main/resources/application.properties` | Env-var-driven credentials |
| `frontend/src/main/java/.../config/RestClientConfig.java` | RestTemplate with BasicAuthenticationInterceptor |
| `frontend/src/main/resources/application.properties` | Frontend's BACKEND_USER / BACKEND_PASSWORD |
| `backend/src/test/java/.../web/HomePageControllerTest.java` | Security test proving anonymous → /login redirect |

---

**Good luck! You understand this deeply — trust your prep.** 🔐✨
