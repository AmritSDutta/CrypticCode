# AGENTS.md

Guidance for AI coding agents working in this repository.

## What this project is

CrypticCode is a Java learning sandbox for cryptography: small service classes in `src/main`,
each exercised by a JUnit test in `src/test`. It is not a library or a production system.
Spring Boot is present only to start an empty application; there are no REST endpoints and the
services are not Spring beans.

## Toolchain

- Java 25 toolchain, Spring Boot 4.2.1, BouncyCastle `bcprov-jdk18on` 1.87, JUnit Jupiter 6.
- Gradle 9.9.4 through the wrapper. Gradle itself needs a JVM from 17 to 27.
- `javax.crypto.KEM` needs JDK 24 or newer, which the toolchain provides.

## Commands

```bash
./gradlew build        # compile, package, run all tests
./gradlew test         # tests only; report in build/reports/tests/test/index.html
./gradlew bootRun      # starts Tomcat on 8080 with no endpoints
docs7 dev docs --port 3333   # preview the docs site (Node 20.19+, @upstash/docs7)
```

Stop any server you start and confirm the port is free before finishing.

## Code conventions

- Keep code simple. Match the existing style: one class per concern, tab indentation,
  private constructor with a static `getInstance()` factory for services that need setup.
- Every new service gets its own test class in the matching test package.
- Tests must not depend on machine-specific paths. Use JUnit's `@TempDir` for files.
- Name the security provider explicitly (`"BC"`) when BouncyCastle is required.
- Do not commit keystore files (`*.ks`, `*.jks`, `*.p12`, `*.pfx`) or `.env` files. Never read
  `.env` files.

## Known traps

- `build.gradle` is intentional. Change it only when asked.
- In BouncyCastle 1.87 the ML-KEM parameter sets live in `MLKEMParameterSpec`, not
  `KEMParameterSpec`, and `initialize` requires one.
- Do not build hashes or binary data with `new String(bytes)`. The default charset is UTF-8 and
  the result is lossy. Use hex or Base64.
- `gradle/wrapper/gradle-wrapper.jar` must stay in git. Do not add a bare `*.jar` rule without an
  exception for it.

## Documentation

`docs/` is a docs7 site (`docs.json` plus MDX pages).

- Every `.mdx` page must be listed in `navigation.groups` in `docs/docs.json`, or it renders
  nowhere.
- Each page needs `title` and `description` frontmatter and an H1.
- Document what the code does, verified against the source, not what a README or memory says.
  Do not state exact test counts; they go stale.
- When code changes, update the matching page, the file listing in `docs/architecture.mdx`, and
  the test table in `docs/testing.mdx`.
- Validate before finishing:
  `node ~/.agents/skills/docs7-playbook/scripts/validate_docs.mjs docs` and
  `node ~/.agents/skills/docs7-playbook/scripts/validate-mermaid.mjs docs/*.mdx`.

## Git

Do not commit or push unless asked. `.idea/`, `.gradle/` and `build/` are ignored.
