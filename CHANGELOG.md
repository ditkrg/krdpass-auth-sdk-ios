# Changelog

## [1.6.1] - 2026-12-30

### Fixed

- `refreshTokens` loads the signing keys before it spends the refresh token, so a failed key
  download no longer loses the session.
- A signing key change during several checks at once no longer rejects valid tokens.
- A key set without any usable key is no longer cached.
- Requests to KRDPASS refuse HTTP redirects.
- An ID token with an unreadable segment is reported as an invalid token.
- A permanent 4xx answer is reported the same way from every method.
- The setup guide covers apps that use a scene delegate. Without that step the return from
  KRDPASS is missed and sign-in ends as `cancelled`.

## [1.6.0] - 2026-08-18

Initial release.
