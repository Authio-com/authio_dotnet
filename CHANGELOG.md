# Changelog

## [0.3.0] — 2027-01-01

### Breaking

- Token verification requires a project ID. With no `ProjectId` and no `AUTHIO_PROJECT_ID`, `Sessions.VerifyAsync` and `Verifier.VerifyAsync` throw `AuthioException` with code `config_error` instead of warning and accepting tokens from any Authio project. Set `ProjectId` or `AUTHIO_PROJECT_ID`. To opt out on purpose, set `AllowAnyProject = true`.

### Fixed

- Malformed tokens (wrong JSON types, bad signature encoding, non-integer `exp`) are rejected as `invalid_token`. They no longer leak `InvalidOperationException` or `FormatException`.
