# Security Analysis: AES-GCM with PBKDF2

## 1. Threat Model
- **Eavesdroppers**
- **Active network attackers**
- **Offline attackers** with access to stored payloads
- **Malicious insiders** who can access files/payloads

Goals of adversaries:
- **Decrypt messages**
- **Forge/modify messages** undetected
- **Recover keys** (via brute-force or leaks)

## 2. Potential Attack Vectors
- **Weak passphrase brute-forcing** via offline attacks against PBKDF2 hashes
- **Key/nonce reuse vulnerabilities** in AES-GCM
- **Authentication tag forgery attempts**
- **Replay attacks** (resubmitting valid ciphertexts)
- **Side-channel timing attacks** during crypto operations
- **Salt/ciphertext storage compromise**

## 3. Implemented Mitigations
- **High-iteration PBKDF2 (200k)** slows brute-force attacks
- **Random 16-byte salt per derivation** prevents rainbow tables and makes each key unique
- **AES-GCM (AEAD)** provides confidentiality + integrity; tampering causes decryption failure (InvalidTag)
- **Random 12-byte nonce per encryption** prevents deterministic encryption and protects against many GCM misuse risks
- **Base64 encoding** enables safe storage/transmission across systems

## 4. Remaining Limitations & Recommendations
- **Password strength is critical**: recommend strong passphrases (e.g., length≥12, mixed character classes)
- **Argon2 is preferable** to PBKDF2 in production for GPU/ASIC resistance when feasible
- **No protection against host compromise** (malware, memory scraping): consider OS hardening and endpoint security
- **Use secure key storage** (e.g., OS keychain, KMS/HSM) for production; avoid keeping passwords in scripts
- **Key rotation policies** and re-encryption of stored data periodically
- **Memory hygiene**: zeroize sensitive buffers when possible (Python limits low-level control)

## 5. Operational Guidance
- **Never reuse (key, nonce) pairs**. This tool enforces fresh nonce generation; avoid custom nonce inputs.
- **Store salt and nonce together with ciphertext**; they are not secret but are required for decryption.
- **Handle decryption failures securely** by treating InvalidTag as a hard error; do not leak partial plaintext.
- **Back up payloads** and manage access controls. Consider adding AAD for context-binding if needed.
