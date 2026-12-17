# Research: StorageSecurity ACLs + DPAPI (for `windows` crate port)

Status: DPAPI **done** 2026-12-17 in `settings_secret_protector.rs` via direct
FFI (crypt32 `CryptProtectData`/`CryptUnprotectData`, bcrypt SHA-256 for the
entropy) - interop verified both directions against the C# `ProtectedData`
implementation (same user profile). Private DACL **done** 2026-12-17 in
`native/security.rs` (self-relative SD builder + `SetNamedSecurityInfoW`),
wired into `storage_security.rs` (dir/file) and the pipe transport
(`PipeServer::create_secured`); verified applied on real dirs/files and by
the secured-pipe roundtrip test. Sources are the C# originals in
`src/OpenWire.Service/Storage/`.

## DPAPI (`SettingsSecretProtector.cs`)
- Format: `"dpapi:v1:" + Base64(CryptProtectData(utf8, entropy, CurrentUser))`.
- Entropy: `SHA256(UTF8("OpenWire.Settings.VirusTotalApiKey.v1"))`.
- Rust implementation (done): direct FFI declarations against `crypt32`
  (`CryptProtectData`/`CryptUnprotectData`, `CRYPT_INTEGER_BLOB`, flag
  `CRYPTPROTECT_UI_FORBIDDEN`; blob freed with `LocalFree`) and `bcrypt`
  (`BCryptOpenAlgorithmProvider("SHA256")`, `BCryptGetProperty("ObjectLength")`,
  hash create/data/finish). Note: `DigestLength` is not queryable on the
  provider handle (STATUS_NOT_FOUND) - 32 is hardcoded for SHA-256.
- Failure semantics to preserve: unprotect of bad base64 / bad DPAPI -> `""`;
  non-prefixed value -> returned as-is (legacy plaintext upgrade path).

## Private DACL (`StorageSecurity.cs`)
- `SetAccessRuleProtection(isProtected: true, preserveInheritance: false)` +
  FullControl for SYSTEM (S-1-5-18), Builtin Administrators (S-1-5-32-544);
  directories also ContainerInherit|ObjectInherit. Current user added only
  when the process is NOT elevated (admin check via token groups).
- Rust implementation (done): `InitializeAcl` + `AddAccessAllowedAceEx`/
  `AddAccessDeniedAceEx`, SD header and ACL in ONE allocation (absolute-SD
  fields are offsets), `RtlAbsoluteToSelfRelativeSD`, then
  `SetNamedSecurityInfoW`. Current user via core `peer_identity`
  (TokenUser SID parsed little-endian sub-authorities + TokenElevation).
- Pipe ACE masks are GENERIC bits (0xC0000000 RW / 0x10000000 full), like
  .NET writes them; specific FILE_* masks get ACCESS_DENIED (verified).
- Drive-type rejection: `GetDriveTypeW(root)` == NETWORK(4)/NO_ROOT(0) -> error.
  (Still TODO in `normalize_local_directory`.)
- Fail-closed: any ACL failure must error, matching C# (no silent fallback).
