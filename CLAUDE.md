# CLAUDE.md

OIDCKit: OpenID Connect sign-in for Vapor apps (one provider, Authorization Code Flow with PKCE), extracted from
WatchSwifty (`PaddXy95/watchswifty`, `Sources/App/Auth/OIDC/`). Used by CookSwifty and, later, WatchSwifty.
Design: `watchswifty/docs/superpowers/specs/2026-12-20-recipe-app-design.md` (part 1).

## Scope
In: discovery, JWKS, token exchange, ID token validation, PKCE, the sealed flow cookie, `TokenCipher`, test fakes
(`OIDCKitTesting`). Out: users, sessions, pages, routes, settings storage, UI texts. An app turns the verified
`OIDCIdentity` into its own account.

## Commands
```bash
swift build
swift test
swift test --filter LiveOIDCProviderTests
```

## Rules
- Dependencies only Vapor, JWTKit, swift-crypto, swift-nio. No Fluent, no Elementary, no app types.
- Swift 6 with `ExistentialAny`, `InternalImportsByDefault` (use `public import` for modules in public signatures),
  `MemberImportVisibility`, `InferIsolatedConformances`, `ImmutableWeakCaptures`.
- Every public declaration has a doc comment. Code, comments, errors and logs are English.
- Swift Testing (`@Suite`, `@Test`, `#expect`), not XCTest.
- SemVer tags; a breaking change to the public API needs a major version and a `### Breaking changes` CHANGELOG entry.
- Commit messages: English Conventional Commits.

## Git workflow
- Work only on `dev` or a branch off `dev`: `git switch dev && git pull && git switch -c feature/<short-description>`.
- Done when all tests are green and the user confirmed. Merge with `git switch dev && git merge --no-ff feature/<…>`.
- On merge conflicts run `git merge --abort` and ask the user.
- Delete branches only after a successful merge (`git branch -d`, never `-D`).
