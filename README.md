# xmip-core-authenticate-basic

Authenticate by HTTP Basic (RFC 7617), both sides. A technology of [xmip-core-authenticate](https://github.com/xmip-io/xmip-core-authenticate).

- **Inward**, `BasicAuthenticator` verifies a `username` claim the first gate read out of `Authorization: Basic`, the base64 text riding as the `basic.credential` proof so the password never reaches the record. It decodes the pair as UTF-8, checks that it names the user the claim names, and asks the capability's password store (`authenticate::store`), the one `password`, `digest` and `scram` verify against too.
- **Outward**, `BasicPresenter` presents a `basic` identity as `Basic <base64(user:password)>` in HTTP's `Authorization` (ADR-0019 clause 3): the user the identity's value names, the password its secret holds. A user holding a colon, or either holding a control character, is refused before anything is written, never saying the password.

The module declares its mechanism, `basic` (`mechanism()`). `xmip-service` links the presenter, behind `authenticate-basic`, which `transport-http` brings for a Location's own secret; it does not link the authenticator (open problem 33).

## Verification

The included workflow is manual-only and calls the versioned shared workflow at
`xmip-io/.github@v1`.
