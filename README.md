# CrypticCode

A learning sandbox for cryptography on the Java platform. Each small service class shows one
idea from the JDK security API (JCA/JCE), BouncyCastle, or post-quantum cryptography, with a JUnit
test that exercises it.

> **Not a security product.** The code is here to be studied and tested. Some examples
> deliberately use outdated algorithms (DES) or simplified designs. Do not copy them into
> production as they are.

## What is inside

| Topic | Class | Guide |
|-------|-------|-------|
| DES in CBC mode | `DESEncryptionService` | [Symmetric encryption](/docs/symmetric-encryption.mdx) |
| AES-256 in GCM mode | `GCMService` | [Symmetric encryption](/docs/symmetric-encryption.mdx) |
| AES-GCM through BouncyCastle | `BCEncryptionService` | [BouncyCastle provider](/docs/bouncycastle-provider.mdx) |
| RSA key pairs and raw RSA | `AsymmetricRSAService` | [RSA](/docs/rsa.mdx) |
| SHA-256 hashing | `HashingService` | [Hashing](/docs/hashing.mdx) |
| PKCS12 keystore | `KeyStoreService` | [Keystore](/docs/keystore.mdx) |
| ML-KEM-768 key encapsulation | `MlKemService` | [ML-KEM and hybrid encryption](/docs/pqc-ml-kem.mdx) |
| ML-DSA-65 signatures | `MlDsaService` | [ML-DSA signatures](/docs/pqc-ml-dsa.mdx) |
| ML-KEM + HKDF + AES-GCM | `HybridEncryptionService` | [ML-KEM and hybrid encryption](/docs/pqc-ml-kem.mdx) |

The application starts a Spring Boot web server but defines no endpoints. The services are plain
classes, not Spring beans; only the tests call them.

## Stack

| Component | Version |
|-----------|---------|
| Java | 25 (Gradle toolchain) |
| Spring Boot | 4.2.1 |
| Gradle | 9.9.4 (wrapper) |
| BouncyCastle | `bcprov-jdk18on` 1.87 |
| JUnit | Jupiter 6 |

The project was recently upgraded from Java 8, Spring Boot 2.5.3 and Gradle 7.1.1. The
[upgrade notes](/docs/upgrade.mdx) list every version that moved and what changed in behaviour.

## Requirements

- **JDK 25** - `build.gradle` builds with a Java 25 toolchain, and Gradle must be able to find it.
- **A JVM from 17 to 27 to run Gradle** - this can be the same JDK 25 or a different one.
- Internet access for the first build.

## Build and test

Run from the repository root. The Gradle wrapper is included, so Gradle does not need to be
installed.

```bash
./gradlew build      # compile, package and run all tests
./gradlew test       # run the tests only
```

The test report is written to `build/reports/tests/test/index.html`.

## Run

```bash
./gradlew bootRun
```

Spring Boot starts Tomcat on port 8080. With no endpoints defined, `http://localhost:8080/`
answers with a 404.

## Layout

```text
src/main/java/com/example/demo/
  CrypticApplication.java      Spring Boot entry point
  crypto/                      DES, AES-GCM, RSA, SHA-256, keystore
  bouncycastle/                AES-GCM through the BouncyCastle provider
  pqc/                         ML-KEM, ML-DSA, hybrid encryption
src/test/java/com/example/demo/  one test class per service
docs/                          documentation site
```

## Documentation

The `docs/` folder is a docs7 site (`@upstash/docs7`) written in MDX. Read the pages directly, or
preview them as a website:

```bash
npm install -g @upstash/docs7
docs7 dev docs --port 3333
```

Then open `http://localhost:3333`. Start with the [introduction](/docs/index.mdx), and see
[security notes](/docs/security-notes.mdx) before reusing any example.
