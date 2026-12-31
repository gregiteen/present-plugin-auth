---
type: ui-chunk:chunk
title: Use-only credential readiness
description: Review the native credential operation and encrypted custody contract without reading a secret.
timestamp: "2026-12-31T05:03:00Z"
plugin: auth
panel: home
id: use-only-readiness
intents: [check use-only credential readiness, review native credential broker, check password import readiness]
surfaces: [page, right]
operations: [use-only, use-only-qualify]
---

<section>
  <h2>Use-only credential readiness</h2>
  <p><code>present auth use-only status --json</code> reports the native capability and qualification state without opening a credential store. The separate encrypted custody and bounded operation contract are synthetic-tested only.</p>
  <p>Run <code>present auth use-only-qualify --json</code> for an actual local, disposable synthetic HTTP service and restart check. Real key execution and password import remain disabled pending owner-native key custody, durable approval and grant binding, and host privilege isolation. Existing authorized legacy export workflows remain unchanged.</p>
</section>
