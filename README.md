# GodParticle agent chassis

MIT. Python 3.10+ with truststore for online TLS. The TypeScript provider builds through Node 24 without bundling a runtime dependency. Install the four local wheels from phase2-foundry/dist together. From phase2-foundry run `python generate_factory.py`, `python -m pytest -q` and `python build_wheels.py` after changing a tool. The generator refreshes the two MIT LocalVault inputs from a fixed allowlist. Existing validators and the MSIX tree stay independent.

## Operating modes

- `w2-obbba-mcp` and `ec01-1099-mcp` use offline newline-delimited stdio. Use `--list` for schemas and `--call TOOL` for one JSON object on stdin. The VS Code provider starts the installed executable in offline mode.
- `--transport http` serves loopback POST /mcp and /tools/{name}. Use a TLS proxy with authentication, rate and time limits for hosted access. Browser requests require an exact GP_ALLOWED_ORIGIN. De-identify input before using any hosted tool.
- Only `--online` opts into provider calls. HTTP never inherits a customer key. Offline calls return checkout instructions for paid operations. A null URL means the channel has no verified endpoint. Never pass credentials in tool arguments. Avoid logging request bodies, payment headers or results.
- Register pure read-only handlers with Server.add. The accepted input schema subset is object properties, required and closed objects, minProperties, typed arrays with item limits, enum, primitive types, numeric bounds and string lengths. Domain validators run before charges. Gate batch and export methods with paid=True. Results are released only on successful authorization.

## Billing configuration

Use the product prefix W2_OBBBA or EC01_1099. Operator configuration comes from the process environment. Keep it outside the tree.

1. Supply the product prefix plus _LICENSE_KEY locally or X-Polar-License-Key on HTTP. W-2 pins its benefit. The 1099 pack requires a verified EC01_1099_BENEFIT_ID before activation.
2. GODPARTICLE_API_KEY or X-GodParticle-Api-Key (prefix `GPAPI`) must be a Polar license for GP_METER_BENEFIT_ID (default `607cb3e9-ff18-42bd-a315-b1c3f5730880`, paired with Credits Benefit `4034848d-fc3c-4fab-b9a9-1cd146fc277f` and Meter `e40570bd-9295-4fa9-b5a4-14329df42591`). Configure GP_POLAR_ACCESS_TOKEN for event ingestion and optionally override GP_METER_CHECKOUT_URL (default `https://buy.polar.sh/polar_cl_zbL53gEC4vHoRGPMyZHFSsbfxhgFCxMXbfyaP4KY2Hv`). Configure the provider to enforce credit exhaustion on the entitlement. The hook emits one `mcp_tool_call` event per authorized invocation with product, tool and numeric `units`. It does not maintain a separate credit balance.
3. Set the product prefix plus _X402_URL (HTTPS base ending in /tools), _X402_AMOUNT (USDC atomic units) and _X402_PAY_TO. Configure GP_FACILITATOR_URL with a trusted x402 v2 exact Base facilitator that rejects spent authorizations, optionally GP_FACILITATOR_TOKEN. Retry REST 402 with PAYMENT-SIGNATURE. X-PAYMENT also accepts v2 envelopes. Settlement must succeed before releasing results.
4. For Apify set the product prefix plus _APIFY_MCP_URL after deployment and configure paid-tool-call PPE. Only the hosted Actor uses X-Actor-Request-Id, ACTOR_RUN_ID and APIFY_TOKEN. Trust this header only behind Apify ingress. Test charge limits and retry handling before deployment.

## Release order

Run offline validation, publish the MIT core and chassis before their adapters, then verify the exact PyPI versions and README ownership markers. The generated manual OIDC workflow assumes one package per GitHub repository under GodParticle72774. Server Actor Dockerfiles install the pinned releases. Activate listings only after the paid provider, data handling and fulfillment are checked. The VSIX requires the matching command on PATH.

References include [MCP lifecycle](https://modelcontextprotocol.io/specification/2026-07-28/basic/lifecycle), [registry publishing](https://modelcontextprotocol.io/registry/github-actions), [VS Code MCP providers](https://code.visualstudio.com/api/extension-guides/ai/mcp), [Actor manifests](https://docs.apify.com/platform/actors/development/actor-definition/actor-json), [Polar validation](https://polar.sh/docs/api-reference/customer-portal/license-keys/validate) and [event ingestion](https://polar.sh/docs/api-reference/events/ingest).

## Local 1.0.1 preflight

Use a unique Idempotency-Key or Mcp-Request-Id for each metered operation and reuse it on retries. A new request without either header receives a fresh event ID. Never include customer data in request IDs. Send keys through the documented environment or credential headers only. HTTP validation always checks the provider. CLI grants use a local digest cache. Use --online for first activation and refresh. Grace applies only to temporary provider failure and never extends explicit expiry. To clear a local grant, remove its local entitlement cache while the client is stopped.

One-time grants refresh after seven days with 30 days of outage grace. Annual grants refresh after one day with seven days of outage grace. Set the product prefix followed by _TEAM_BENEFIT_ID or _ORG_BENEFIT_ID and related checkout URLs only after verifying the corresponding product.
