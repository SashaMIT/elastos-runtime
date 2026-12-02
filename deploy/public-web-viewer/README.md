# Public web viewer gateway

The public web viewer gives `base.ela.city` a read-only HTTPS front door for
protected media and Reader objects. The ElastOS gateway authenticates the
wallet, checks ownership through its backend port, and retrieves clear parts
through the Runtime. Custody share holders keep their routes private and use
Carrier only. The gateway Home owns the public HTTPS service.

## Safety model

`public_web_viewer` is off by default. An operator enables it only on a named
gateway Home and supplies an exact origin allowlist. Use
`https://base.ela.city` in production. Wildcards and plaintext public origins
are invalid. An explicit `http://localhost:<port>` or
`http://127.0.0.1:<port>` entry is for local development only.

The gateway accepts browser bearer tokens. Bearer auth is the only browser
auth path. A browser
first requests `/siwe/challenge`, signs the returned EIP-4361 message with
`personal_sign`, and sends the unchanged message and signature to
`/siwe/verify`. A mint-specific challenge checks ERC ownership before it
returns a session. A wallet-wide session checks ownership when it reads each
mint. Nonces work once and expire quickly. Sessions expire within five minutes
and use an in-memory HMAC key. A gateway restart invalidates all sessions.

This service is a read-only API gateway for `base.ela.city`. It does not serve
an HTML viewer UI.

## WCI read flow (rights signature required)

Browser identity and mint ownership are proved with SIWE only:

1. `POST /siwe/challenge` returns an EIP-4361 message and a one-time nonce.
2. The wallet signs with `personal_sign`.
3. `POST /siwe/verify` checks the signature and returns a short-lived bearer
   session for the mint or wallet scope.

WCI media and object reads are separate. They need a rights signature chain the
backend verifies before it asks quorum holders for clear bytes:

1. `POST /custody/prepare` — start a bounded read session for a mint the wallet
   owns. The caller sends the SIWE bearer token in the `Authorization` header.
2. `POST /custody/open` — complete the session open after the rights signature
   is validated. The JSON response includes a short-lived custody bearer token
   (`elastos.public-web-viewer.custody-session.v1`) and a viewer session handle.
3. `GET /media/<mint_id>` and `GET /object/<mint_id>/<chunk_index>` — stream one
   bounded part. Send the custody bearer from step 2 in the `Authorization:
   Bearer` header. These paths are not under `/custody/`; `/custody/media/...`
   and `/custody/object/...` are not registered and return `404`.
4. `POST /custody/close` — release the session. Send the same custody bearer in
   `Authorization`.

A SIWE-only bearer from `POST /siwe/verify` (`elastos.public-web-viewer.session.v1`,
without a custody viewer handle) does not authorize WCI reads. On the WCI
backend those `GET /media/<mint_id>` and `GET /object/<mint_id>/<chunk_index>`
calls return `401` until the wallet completes the prepare/open chain and uses
the custody bearer from `POST /custody/open`.

The gateway applies the same wallet, IP, request-rate, concurrent-stream, and
temporary-staging limits on every path above.

The injected backend performs the WCI ownership and 2-of-3 retrieval work. It
returns one bounded staged part. The public module does not hold a custody
share. The backend keeps the private holder topology.

Legacy Lit content can remain available through a separate read-only
compatibility adapter. Keep that adapter behind the same backend port and
admission rules. Its authority is read only; write, mint, custody, and session
signing authority stay with their existing owners.

## Deployment layout

Use a dedicated stateless gateway Home for the public listener. This Home owns
the public TLS-facing Runtime identity and short-lived web sessions. Custody
shares and user applications stay on their existing Homes. Configure the
gateway's protected-content
backend to contact the custody key-share holders over Carrier. The holder
Homes accept only their normal Carrier contract and keep their provider routes
private.

Cloudflare terminates the public edge connection. Nginx on each gateway node
verifies Cloudflare Authenticated Origin Pulls, restores the client address
only from Cloudflare networks, enforces the exact browser origin, and proxies
streaming responses without buffering. The example upstream lists multiple
gateway/WCI ingress nodes with passive failover. Each node uses the same
policy, but each process has its own session key and rate counters. A client
repeats SIWE after failover unless the load balancer keeps it on the node that
issued its token.

Set `trust_forwarded_for = true` only when the Runtime port accepts traffic
from this hardened Nginx layer. Keep it `false` when a client can reach the
Runtime port directly. Bind that upstream port to loopback or a private
interface and restrict it with the host firewall.

## Operator runbook

1. Prepare a dedicated gateway Home. Give it a stable data path and a receipt
   that binds the installed Runtime and component hashes. Keep custody shares
   on the private holder Homes.
2. Configure the viewer with `enabled = true`, the exact
   `https://base.ela.city` origin, SIWE domain `base.ela.city`, Base chain ID
   `8453`, short nonce and session TTLs, and limits sized for the node. Keep
   every TTL and cap at or below the module's validated maximum.
3. Configure the backend port for WCI ownership and quorum reads over Carrier.
   Confirm that a non-owner is refused before exposing the listener.
4. Install `nginx.conf.example`. Replace certificate paths, the Cloudflare CA
   path, private upstream addresses, resolver details, and log destinations.
   Install a current Cloudflare address allowlist in
   `/etc/nginx/snippets/cloudflare-real-ip.conf`.
5. Validate and reload Nginx with `nginx -t` and the service manager. The safe
   access log format omits bearer tokens and SIWE messages.
6. Check the preflight response:

   ```sh
   curl -i -X OPTIONS https://viewer.example/public/viewer/siwe/challenge \
     -H 'Origin: https://base.ela.city' \
     -H 'Access-Control-Request-Method: POST' \
     -H 'Access-Control-Request-Headers: Content-Type'
   ```

   The response is `204`, returns the exact origin, sets `Vary: Origin`, lists
   only `GET, POST, OPTIONS` and `Authorization, Content-Type`, says
   `Access-Control-Allow-Credentials: false`, and sets `no-store` and
   `nosniff`. Repeat with an unlisted origin and confirm `403` without an
   allow-origin header.
7. Complete SIWE with an owner wallet. Check a full media read, a `Range:
   bytes=0-1023` read, and one Reader chunk. Confirm `200` or `206`, `no-store`,
   `nosniff`, and the expected content type. Then check a non-owner, a replayed
   nonce, and an expired token; each request stays closed.
8. Exercise failover by taking one upstream node out of service. Confirm that
   Nginx selects another healthy node and that a fresh SIWE session can read
   the same mint through the WCI quorum.

Monitor `429` responses, upstream failures, active streams, and staged bytes.
An increase can show abuse or a slow consumer. The health response reports
capacity only. HMAC keys, Carrier routes, custody nodes, and provider topology
remain private.
