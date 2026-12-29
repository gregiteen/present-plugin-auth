# Auth Capability Brick

Copy `capability/` into your application or vendor it via `scaffold-app --bricks auth`.

```js
import {
  signHandoffAssertion,
  verifyHandoffAssertion,
  issueMagicLinkChallenge,
  verifyMagicLinkChallenge,
  createWebAuthnChallengeStore,
} from "./capability/index.mjs";

const handoff = signHandoffAssertion({
  secret: handoffSigningSecret,
  username: "me",
  targetOrigin: "https://app.bandmgr.live",
  nextPath: "/dashboard",
});

const session = verifyHandoffAssertion({
  token: handoff.token,
  secret: handoffSigningSecret,
  expectedOrigin: "https://app.bandmgr.live",
  consumedNonces,
});
```

All signing secrets, allowed origins, and nonces are supplied explicitly by the application.
