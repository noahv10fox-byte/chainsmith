# Changelog

All notable changes to this project will be documented in this file.

## [0.25.0] - 2026-12-16

### Added
- `--pad-byte BYTE` customises the byte used by `--pad` (default 0x41). The
  value is reported in JSON output as `pad_byte` and used in the Python
  snippet. `schema_version` stays 1.

## [0.24.0] - 2026-12-16

### Added
- `--prefix HEX` prepends raw hex bytes before the payload, complementing
  `--suffix`. Supported in JSON output (`prefix_hex`), Python output, and
  `--max-bytes` accounting. `schema_version` stays 1.

## [0.23.0] - 2026-12-15

### Added
- Previous release.
