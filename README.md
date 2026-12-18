# radius-light

A local stand-in for Radius service. It allows connecting the execution environments
to Pi's [p4](https://github.com/earendil-works/pi/tree/main/apps/p4) while keeping
all your connections on a local network.

The purpose is not to provide a production-level public-facing ready service
as an alternative to radius services, neither to have a feature parity
with the radius service.

`pi-env` agents enroll with it and connect to it, and p4 lists, enrolls and
removes machines and runs pi-env sessions on them through it. It speaks the wire contracts p4 and pi-env already use:

- management: `GET /v1/pi/servers?kind=env`, `POST /v1/pi/servers/enrollments`, `DELETE /v1/pi/servers/{organization}/{server}`
- tokens: `POST /v1/oauth/token` with the enrollment-code and `refresh_token` grants (client `pi-env`), and the
  device-code, `authorization_code` and `refresh_token` grants (client `pi-gateway`, p4's sign-in)
- p4 sign-in: `GET /v1/oauth` (the browser flow's discovery), the authorization page `/authorize` (with the
  `authorization_code` grant it mints), `POST /v1/oauth/device`, the owner's approval page `/device`, and `GET /v1/context`
- relay: `pi-server.host.v6` (and `pi-server.host.v5`, the newest a host offers wins) and `pi-server.client.v2` on
  `/v1/servers/{id}/connect`, `pi-server.channel.v1` on `/v1/servers/{id}/channels/{connection}`; a host that asks for
  channel tickets (`?channel_tickets=1`) gets a single-use one in each `connection_open` and pairs its channel socket by
  the `x-radius-channel-ticket` header, without a bearer

The shared secret authenticates management requests and client channels. Agents get their own machine-bound
credentials when they redeem an enrollment code. There is one fixed organization (`radius-light`) and owner
(`radius-light-owner`). Browser forwarding, public origins, device/browser enrollment of agents, model gateway, backup
storage and installers are out of scope.

## Running the service

Requires Node.js 22.18 or later. The service runs from its TypeScript sources.

```sh
npm install --ignore-scripts
export RADIUS_LIGHT_GATEWAY=http://127.0.0.1:8787 \
export RADIUS_LIGHT_SECRET='a long random secret' \
export RADIUS_LIGHT_STATE_DIR="$HOME/.local/state/radius-light" \
npm start
```

On p4 side, let the app know about the radius-light:

```sh
export PI_ROAM_RADIUS_GATEWAY="${RADIUS_LIGHT_GATEWAY}"
```

All three variables are required and are read at startup only. To change them, restart the service.

- `RADIUS_LIGHT_GATEWAY`: the origin that agents and p4 use, an `http://` origin on a loopback host: `localhost`, an
  address in 127.0.0.0/8, or `[::1]`, with a nonzero port (an optional trailing `/`; no credentials, path, query or
  fragment). The service listens there only: on the literal address, or on both `127.0.0.1` and `::1` for
  `localhost`. It never listens on a wildcard address. To reach it from another machine, tunnel to that
  listener.
- `RADIUS_LIGHT_SECRET`: any nonempty value. If you change it, only management and client authentication change.
  Agent credentials and outstanding enrollment codes stay valid.
- `RADIUS_LIGHT_STATE_DIR`: the registry, created with owner-only permissions if missing. Only one service process may
  use a state directory at a time. A crashed process holds no lock, so the next start works.

The service stops on SIGINT or SIGTERM and closes every connection. Running sessions are not resumed after a restart.
Agents reconnect with their saved credentials. It exits with status 1 if startup fails, for example because of invalid
configuration, corrupt or unsupported state, a state directory owned by another process, or an address in use. It also
exits with status 1 if it cannot write its state while running.

### State

`state.json` is one versioned JSON snapshot. The service replaces it atomically before it confirms any enrollment,
refresh, code issue or removal. It holds registrations, names, `lastSeenAt`, SHA-256 hashes of credentials and codes
with their expiry, and removed machine IDs, which are never registered again. It never holds a usable token or code.
`owner.lock` holds no data: the service keeps an exclusive SQLite lock on it (built-in `node:sqlite`), and the
operating system releases that lock when the process ends.

Lifetimes: access tokens last 24 hours. Refresh tokens stay valid until the machine is removed. Enrollment codes last
10 minutes and can be used once.

## Signing p4 in

Start p4 with `PI_ROAM_RADIUS_GATEWAY` set to the relay's gateway, written as p4 accepts it: `http://localhost:<port>`,
`http://127.0.0.1:<port>` or `http://[::1]:<port>` (p4 accepts no other loopback spelling). Then use p4's existing Radius
sign-in; sign out of a hosted Radius account first, since a saved sign-in keeps its own gateway. p4 offers two methods:

- **Sign in with browser** (the default): p4 discovers the relay's OAuth config at `GET /v1/oauth` and opens its
  `/authorize` page. Enter `RADIUS_LIGHT_SECRET` there and approve: the browser returns to p4 (its loopback callback
  address), which exchanges the single-use authorization code for the shared secret. The code is bound to the return
  address p4 named and to its PKCE verifier, and lasts 10 minutes.
- **Sign in with device code**: p4 shows a code and a link to the relay's `/device` page. Open it, enter the code and
  `RADIUS_LIGHT_SECRET`, and approve.

- What p4 gets is the shared secret itself, as both its access and refresh token, with a 24-hour refresh interval. A
  refresh succeeds while the refresh token is the current secret; the secret does not expire.
- Sign-in attempts last 10 minutes, are kept in memory only (a restart forgets them; start again) and are redeemed once.
  A completed sign-in survives restarts, since p4 keeps the secret.
- Changing `RADIUS_LIGHT_SECRET` signs p4 out: sign in again. Agents keep their credentials.
- p4's Sign out forgets the secret in p4 only; nothing is revoked at the relay.
- The approval pages use no scripts and accept the code (the device flow) or the secret only in their forms' POST
  bodies, from their own origin. The browser flow's approval page carries an unguessable request handle in a hidden
  field instead of echoing the sign-in's parameters back into the page. Its form may also end on a loopback address
  (`form-action` lists `http://localhost:*` and `http://127.0.0.1:*` on any port, and the same over `https`): its
  approval sends the browser back to p4's callback there, and a browser checks a form submission's redirects against
  `form-action` too — Chrome reports that block as a violation of the form's own action URL.
- The relay serves no models or backups: after signing in, turn off **Add Radius models to Pi** in p4's Settings and
  leave Radius backups unconfigured.

## Enrolling an agent

`POST /v1/pi/servers/enrollments` (p4's "add machine") returns a code and commands for an already-installed `pi-env`:

```sh
pi-env install --gateway 'http://127.0.0.1:8787' --code 'XXXXXXXXXXXXXXXXXXXX' --name 'my machine'
```

To run several agents on one machine, give each its own `--state` directory (and `--service-name`). Complete setup with
p4 is documented by the integration work.

## Limits

- HTTP request bodies: 16 KiB (`413` beyond).
- Host control messages: 16 KiB (the host is closed with `1009`).
- Relayed messages: 32 MiB (the session is closed with `1009`).
- Sessions per machine: 32, counting pending and active (`503` beyond).
- Pairing: a client's upgrade waits 5 s for the agent's channel. Results: `504` on timeout, `403` if the agent refuses
  with 1008, `502` for other refusals, `503` if the host is lost.

## Development

```sh
npm run check    # type check
npm test         # service tests: the executable with temporary state under .tmp/ and synthetic agents and clients
node --test test/relay.test.ts   # one file
npm run clean    # remove .tmp/
```

`src/shared.ts` holds the fixed identity and the validation of `RADIUS_LIGHT_GATEWAY` and `RADIUS_LIGHT_SECRET`.
Importing it has no side effects and does not start the service. `src/sign-ins.ts` keeps p4's pending sign-in attempts
(device and browser); `src/api.ts` serves their endpoints and the approval pages.
