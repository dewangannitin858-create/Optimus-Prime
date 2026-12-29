# Optimus-Prime Air-Gapped Red-vs-Blue Lab Blueprint

This guide is for Optimus-Prime (formerly BeeSecure); internal Python package
names remain unchanged for compatibility.

This is a blueprint for later authorized defensive testing, not a claim that
the container was built or executed. The supplied Compose network is an
internal-only bridge. The defender has no published host ports, host mounts,
Docker socket, or runtime path to internet egress.

## Safe setup and execution

1. Use a disposable Linux VM or isolated Linux Docker host owned by the
   operator. Do not run this lab on a daily-driver Windows host, especially
   one exposing SMB port 445. Disable shared folders, shared clipboard,
   bridged networking, and host device passthrough.
2. Keep the VM disconnected from untrusted networks. Pre-stage and verify the
   required base image and Python dependency artifacts through an approved
   offline process before disconnecting. Do not add a host mount or attach an
   external network to make a build succeed.
3. Review `lab/docker-compose.lab.yml`, the referenced sandbox Dockerfile,
   and dependency/image provenance. The Compose file contains no published
   ports or volumes and attaches the `optimus-prime` service only to
   `optimus-prime-lab-internal`.
4. From the repository root in the disposable VM, inspect the resolved
   configuration without starting services:

   ```sh
   docker compose -f lab/docker-compose.lab.yml config
   ```

5. Only after the VM operator approves the staged artifacts and configuration,
   start the defender inside that VM:

   ```sh
   docker compose -f lab/docker-compose.lab.yml up --build --no-deps
   ```

   If the build attempts to fetch a missing artifact, stop; do not enable
   internet access. Resolve it by an approved offline staging process.
6. Run repeatable tests from the isolated VM's local test environment. Keep
   every endpoint loopback-only and use generated synthetic inputs. Do not
   connect an offensive framework, external/LAN targets, real user data, or
   real credentials. The commented `manual-lab` runner is intentionally
   inactive and is not wired to launch any reference code.
7. Record the repository commit, test IDs, config, dependency/image provenance,
   and time for each run. Afterward stop and remove the lab services:

   ```sh
   docker compose -f lab/docker-compose.lab.yml down --remove-orphans
   ```

## Repeatable defensive benchmarks

For each fixed test set, report:

- blocked/rejected request count and allowed count;
- false-positive and false-negative counts against reviewed expected outcomes;
- per-case latency (median and tail percentile), with measurement method;
- peak memory and process usage from the isolated VM;
- exact pytest passed/skipped/failed totals and skip reasons;
- audit-log verification result and record count/head hash checkpoint status.

Use the same synthetic inputs, VM resource limits, image, and test procedure
for comparisons. Keep a trusted audit checkpoint outside the host holding the
log (preferably in an independently controlled system); a checkpoint stored
beside the log cannot detect a local full-log rewrite. Do not invent benchmark
measurements, hashes, or checkpoint values.

## Limitations before production claims

The Docker runtime has not been executed live on Linux. Dependencies still
need hash-locking and a signed SBOM, the base image needs digest pinning, and
independent third-party penetration testing remains required. Deep/Extreme
interfaces remain inert. This blueprint and its static test are not a
certification or high-assurance claim.
