# KingsGuard implementation contract

Build a local, functional vertical slice before expanding connectors. The repository did not exist at inspection. No existing user project is modified.

## Acceptance gates

1. A fresh migrated database supports authentication, roles, authorized ingestion, durable queued processing and replay-safe event IDs.
2. Synthetic password spray, discovery, privilege, remote execution, credential and transfer scenarios produce evidence-linked detections; a benign scenario does not.
3. The React interface uses the real API for overview, live events, incidents, assets, investigations, response simulation, rule configuration and the lab.
4. Investigations cite stored event IDs/times, distinguish observations/inferences/hypotheses, and work when no model is available.
5. Simulated response requires approval, rejects protected/unowned targets, supports expiry/rollback, rate limits and emergency stop. No live containment is shipped.
6. Backend unit/integration tests, frontend compile/build and browser workflow tests run. Environment-dependent verification limits are recorded honestly.
7. Migrations, environment examples, native and Compose commands, the ten requested documents and explicit production limitations are delivered.

## Structure

- `backend/sentinel`: config, SQLAlchemy models, auth, ingestion, detection, investigation, policy, threat intelligence, API and worker.
- `backend/migrations`: Alembic migrations.
- `backend/tests`: unit and API integration tests.
- `frontend/src`: typed React operations console, Tailwind styles.
- `frontend/e2e`: Playwright tests against the running application.
- `scripts`: environment initialization and native development lifecycle.
- Root documentation and `compose.yaml`: operations, deployment and design decisions.

## Scope and sequence

1. Foundation: schema, auth, migrations, durable processing, normalized/file ingestion, synthetic scenarios.
2. Analyst workflow: detections, events, assets, incident evidence, responsive live interface.
3. Guarded extensions: structured investigation, offline fallback, simulation response policy, explainable automation score, STIX/KEV file ingestion.
4. Verification and handoff: negative security tests, scenario quality metrics, browser tests, documentation and limitations.

Full native Windows/Linux/Entra/AWS collectors, live EDR/firewall/identity response, TAXII polling, enterprise OIDC browser redirect, Kubernetes/HA certification, independent security review and production load qualification are future phases. Normalized API supports those sources now without claiming native collection.

## Company-readiness continuation

The requested path from the Windows pilot to a company-usable defensive product is tracked sequentially in [the company-readiness program plan](.unlazy/company-readiness/PLAN.md). The first implementation increment adds clean Windows install/uninstall qualification on a disposable CI runner. Central management, tenant separation, managed remote agent lifecycle, more live integrations and production qualification remain open stages; passing local build checks does not qualify the product for production.
