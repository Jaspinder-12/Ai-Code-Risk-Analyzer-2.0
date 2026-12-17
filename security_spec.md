# Firestore Security Rules Specification (AI Code Risk Analyzer)

## Data Invariants
1. Default-deny catch-all at root (`match /{document=**} { allow read, write: if false; }`).
2. Only authenticated, email-verified users (`request.auth != null && request.auth.token.email_verified == true`) can read or write their own `/users/{userId}` document, `/users/{userId}/private/info` PII document, or `/users/{userId}/scans/{scanId}` scan history.
3. No blanket `isSignedIn()` list/get access; every `list` rule explicitly requires `resource.data.ownerId == request.auth.uid` or path-owner equality without `get()`/`exists()` inside `list`.
4. Path variables (`userId`, `scanId`) enforce `isValidId()` (`^[a-zA-Z0-9_-]+$`, `<= 128` chars) on single-document operations.
5. `uid` and `ownerId` must equal `request.auth.uid` on create and remain immutable on update.
6. `createdAt` must equal `request.time` on create and remain immutable on update; `updatedAt` must equal `request.time` on both create and update.
7. All strings enforce `.size()` bounds synchronized with `firebase-blueprint.json` (`code <= 50000`, `codePreview <= 160`, `filePath <= 256`, `provider <= 120`, `language <= 64`).
8. `resultMap` is validated as a native `map` with bounded `vulnerabilities` list (`<= 200`), preventing arbitrary JSON-string smuggling or unbounded document bloat.
9. Shadow fields (e.g., `role`, `isAdmin`, `quotaBypass`) are rejected via strict `keys().hasAll(...) && keys().hasOnly(...)` and `affectedKeys().hasOnly(...)`.

## The "Dirty Dozen" Adversarial Payloads
1. Unauthenticated read of `/users/userA/scans/scan1` -> `PERMISSION_DENIED`
2. Unverified email (`email_verified: false`) writing `/users/userA` -> `PERMISSION_DENIED`
3. Cross-user read (`userB` reading `/users/userA/scans/scan1`) -> `PERMISSION_DENIED`
4. Cross-user PII read (`userB` reading `/users/userA/private/info`) -> `PERMISSION_DENIED`
5. Identity spoofing (`userB` creating `/users/userB/scans/scan1` with `ownerId: "userA"`) -> `PERMISSION_DENIED`
6. Shadow field injection (`userA` creating profile with `isAdmin: true`) -> `PERMISSION_DENIED`
7. Oversized `code` payload (`> 50000` chars) -> `PERMISSION_DENIED`
8. Backdated timestamp (`createdAt != request.time`) -> `PERMISSION_DENIED`
9. Immutable field mutation (`update` changing `ownerId` or `createdAt`) -> `PERMISSION_DENIED`
10. Invalid `riskLevel` enum (`"Arbitrary"`) -> `PERMISSION_DENIED`
11. Resource ID poisoning (`scanId` containing 1KB string or `/../`) -> `PERMISSION_DENIED`
12. `resultMap.vulnerabilities` exceeds 200 items or is non-list -> `PERMISSION_DENIED`
