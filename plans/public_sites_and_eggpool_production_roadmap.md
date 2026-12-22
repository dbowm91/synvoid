# Public sites and Eggpool production readiness

Status: **In progress**. Baseline: SynVoid `7f9364c`. This follow-up is
separate from the completed November remediation campaign. It is not a
release, deployment, or general multi-tenant hosting qualification.

## Launch sequence

| Gate | Work | Stop condition |
|---|---|---|
| A. Personal and project sites | Minimal non-root Linux deployment; two explicit site roots; closed fallback; no public management listeners or unnecessary services. Exercise the packaged program's request path, not only config parsing. | On the intended host: verify real HTTPS issuance and renewal, known and unknown hosts, clean reboot, rejected bad reload with last-known-good still serving, and rollback to a pinned artifact. |
| B. Eggpool front door | Stream SSE independently of request size; forward one canonical client IP, the public Host, and the verified scheme. Keep the upstream private and avoid caching, transforms, browser challenges and body logging on inference routes. | A real client gets events before upstream completion, detects premature termination, and cannot cause duplicate inference dispatch via automatic POST retry. Check credentials and synthetic prompt markers are absent from logs. |
| C. Paid traffic | Independently check edge liveness and Eggpool readiness. Bound connection and admission load; observe stream cancellations, timeouts and completion. Prove slow inference cannot starve the public sites. | Drain or switch instances without dropping accepted streams for planned updates, with an explicit timeout and rollback. Until qualified, document that binary upgrades require downtime. |

## Initial implementation scope

- Stage A's packaged smoke uses benign static fixtures. It is not proof of
  public certificate renewal, the VPS service manager, or rollback.
- Stage B starts with the existing H1 transport and a narrowly scoped opt-in
  forwarding policy. Verify that a normal non-streaming site retains its
  existing behavior. Keep request inspection and response streaming distinct.
- Eggpool owns keys, account quotas, usage and billing. SynVoid owns transport,
  edge policy and upstream request attribution. Do not proxy the management
  surface onto the inference hostname by default.
- The first composed drill runs against a paced local provider fixture, not
  real providers or credentials. Observe early event delivery across a quiet
  gap, clean final event, downstream cancellation, upstream interruption,
  and behavior through config reload; distinguish first-token latency from
  time to headers. Start with 10 simultaneous streams and a light static-site
  workload. Record process memory, open connections, errors by reason, added
  p95 first-token delay versus direct Eggpool, and whether cancelled streams
  return capacity.
- Do not widen this pass to DNS, mesh, H3, native plugins, per-customer app
  isolation, or a new hosting control plane. Keep performance qualification
  manual, with the exact version, host, configuration, duration and protocol
  recorded. Correctness checks can be small and deterministic.


### Interrupted SSE responses

For the opt-in direct HTTP upstream SSE lane, SynVoid forwards a body error
instead of reporting EOF. The downstream HTTP/1 adapter hands the failure to
EggServe; HTTP/2 consumes the same fallible body. The configured upstream
response byte limit is cumulative on this lane, including unknown lengths.
After headers have been sent, neither an upstream interruption nor a byte
limit violation can be turned into a replacement HTTP status. SynVoid does
not synthesize provider SSE events or retry this POST. This does not change
the separate streaming-request/WAF path or other proxy transports. A clean
transport EOF also does not prove the provider emitted its completion event;
Eggpool and the client remain responsible for protocol-level completion.

Still to qualify: exercise both downstream protocols with a paced upstream,
including client disconnect, upstream failure, and slow/idle streams. Confirm
the client observes failure and the upstream request is never replayed.

### Repeatable composed qualification

`scripts/qualify-eggpool-edge.py --synvoid PATH --eggpool PATH` runs two
real processes with generated loopback-only configs and a synthetic OpenAI
Responses provider. It uses a first-delta barrier, not a request-duration
threshold. Run the direct Eggpool control before comparing edge results.
The fixture checks completion and usage on normal streams, no success
terminal or replay on a provider interruption, cancellation settlement,
and a successful fresh request after faults. The static vhost must still
serve while each edge stream is held open. `--direct-only` isolates the
Eggpool side; `--check-idle SECONDS` additionally requires the edge to end
and settle a held-open stream before the client deadline. Idle checks are
not part of the default gate until an effective idle policy exists.

Use disposable fixture binaries and the repository root's runtime assets.
The qualification workflow pins the Eggpool revision and uses minimal
Linux binaries so it can run without Docker or a configured provider.
This is not TLS, trusted-proxy enrollment, ten-stream load, Docker
packaging, or a paid-traffic release gate. Do not present a configured
or queued run as a passed qualification.
