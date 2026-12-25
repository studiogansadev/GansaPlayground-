# Studio Gansa — 6-Concept Binder Portfolio (Private Staging)

Password-gated GitHub Pages staging environment for the 6-Concept Binder Portfolio.

## Repository Structure

```
.
├── index.html                  # AES-256-GCM password-gated GitHub Pages entry point (Binder Shell + Concept 1)
├── concepts/
│   └── manifest.json           # Registry for Concepts 1–6 in the top Binder Portfolio switcher bar
└── scripts/
    ├── gate-template.html      # Reusable Web Crypto AES-256-GCM unlock screen template
    └── build-encrypted.ps1     # Encrypts HTML payloads (index.html or concepts/concept-N.enc.json)
```

## Adding Concepts 2–6 Later

1. Author the new concept HTML locally (inside `local-src/`, which is gitignored so unencrypted client assets are never committed).
2. Encrypt it as a standalone encrypted payload:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\build-encrypted.ps1 `
     -Mode encrypt-concept `
     -InputPath .\local-src\concept-2.html `
     -OutputPath .\concepts\concept-2.enc.json `
     -Username <preview-user> `
     -Password <preview-pass>
   ```
3. Update `concepts/manifest.json` to mark `concept-2` as `"status": "live"` (or rebuild `index.html` with `-Mode encrypt-index`). The top Binder Portfolio switcher bar automatically decrypts additional `concepts/concept-N.enc.json` files using the reviewer's active tab session credentials.
