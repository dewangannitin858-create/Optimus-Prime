"""Loopback-only launcher invoked by scripts/deploy.ps1 and scripts/deploy.sh."""

from __future__ import annotations

import os
import signal
import sys

from optimus_prime_doctor import load_security_policy
from optimus_prime_server import RateLimiter, create_server


def main() -> int:
    if len(sys.argv) != 3:
        print("usage: serve_loopback.py <port> <policy_path>", file=sys.stderr)
        return 2
    port = int(sys.argv[1])
    policy_path = sys.argv[2]
    policy = load_security_policy(policy_path)
    api_val = os.environ.pop("OPTIMUS_PRIME_API_TOKEN", "")
    limiter = RateLimiter(
        max_requests=policy.rate_limit_max_requests,
        window_seconds=policy.rate_limit_window_seconds,
        max_clients=policy.rate_limit_max_clients,
    )
    server = create_server(
        api_val,
        host="127.0.0.1",
        port=port,
        limiter=limiter,
        max_concurrent_requests=policy.max_concurrent_requests,
    )
    signal.signal(signal.SIGTERM, lambda *_args: server.shutdown())
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
