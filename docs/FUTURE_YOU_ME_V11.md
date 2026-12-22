# FutureYouMe V11

Shared fail-closed contract at `src/security/future-you-me.mjs`. Protect Me renders a protected claim only when `evaluate()` allows AND a persisted signed receipt exists (Athena); no receipt, no claim. Receipt persistence/signing adapter is not wired yet — that is the next gate, not a live claim.
