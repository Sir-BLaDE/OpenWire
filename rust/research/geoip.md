# Research: GeoIP MMDB reading

C# reference: `GeoIpResolver.cs` uses MaxMind.GeoIP2 `DatabaseReader`
(`FileAccessMode.Memory`), `reader.Country(ip)` -> `Country.IsoCode` /
`Country.Name` (English name), metadata `BuildDate`/`DatabaseType`.
Databases: DB-IP Lite country MMDB (downloaded by `GeoIpUpdater`) or
GeoLite2-Country style files, first readable candidate wins.

## Rust plan
- Crate: `maxminddb` (pure Rust MMDB reader; reads from an owned byte buffer,
  matching Memory mode - the file is not locked and can be hot-swapped).
- Record shape to decode: MaxMind schema
  `{country: {iso_code, names{en,...}}, registered_country: {...}}`.
  DB-IP lite records may use flat `country_code`/`country_name` fields;
  decode both and prefer the MaxMind `country` object (then
  `registered_country`, then flat fields).
- API notes: metadata exposes `database_type` and `build_epoch`
  (build date). Cache per-IP with wholesale clear at 20,000 entries, same
  as C#.
- Local/private/loopback addresses short-circuit to `GeoInfo.Local` via the
  ported `is_local_address` before any lookup.
