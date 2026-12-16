# XDC quantum wallet

A wallet that needs an ECDSA signature **and** one to three post-quantum signatures for every payment,
beside a live 3D view of the test chain it runs on. **Test networks only. The contracts are unaudited.**

## What the picture shows

Everything except the motion is read from the chain.

- **Blocks** appear as they are made. A block is an outline until the next block brings its certificate,
  then it fills in and shows how many validators signed. Small cubes are transactions (up to 8 are drawn).
- **Rings** are the wallet's signatures, in the order the contract checks them.
- **The pink capsule** is your payment. It moves once the chain has answered: through the rings into its
  real block, or to the ring where the contract rejected it.

**Attack this wallet** sends a real transaction signed with the keys you choose to give the attacker. The
remaining signatures are well formed but made for another message.

## Chains

Nothing is assumed about a chain. `scripts/setup-chain.ts` measures it and picks the wallet that fits:

| Wallet | Used when | Can do |
|---|---|---|
| `HybridAccountV3` | fees are not capped | tests its own keys at creation, can change signers, batches, contract calls |
| `HybridAccountCompact` (377 bytes) | the RPC caps one transaction's fee | payments only, the page tests the keys by simulation before funding |
| `HybridAccountV3` + `FalconVerifier` | no precompile and no fee cap | the same, with Falcon checked by a contract (3 to 6 million gas a payment) |
| view only | no precompile and a fee cap | live 3D view |

Measured 2026-12-15: 20220, 5056, 5057 use V3. 5051, 5058, 5059 use Compact (1 XDC fee cap). 20200
and 5060 use V3 with Falcon. 5052 to 5055 are view only. 5061 has no public RPC. Run the setup again when a chain changes.

## Run it

Needs Node 24+.

```bash
npm install && npm run build
node scripts/setup-chain.ts all                  # every chain in src/chains.ts, safe to repeat
node scripts/setup-chain.ts 1234 http://host:8545 # any other chain (its faucet uses the public dev key)
node server/server.ts 20221                      # then open http://localhost:20221/#5056
node scripts/check-live.ts 5056                  # full check with real transactions
node scripts/check-faults.ts 5056                # payments stay correct when the node is flaky
./start.sh                                       # macOS: run as a background service that starts at login
```

The server listens on localhost only, unless `LAN=1` opens it to the local network. Behind a proxy such as
`tailscale serve`, put the extra host name in `APP_HOSTS`.

On a chain run by several clients, use `scripts/compare-clients.ts` before and `scripts/compare-heads.ts` after the
first wallet.

## Limits

- Every visitor from another machine gets 15 requests a second, 2 heavy ones, and 12 faucet payments an hour.

- Keys sit unencrypted in the browser, and the key backup file is plain text.
- All keys are required and there is no recovery: losing one locks the wallet.
- The contract can change a wallet's signers, but this page has no screen for that yet.
- The vote type shown for a chain is recognised by the size of one vote.
- The dots on a block count the votes. They do not say which validator signed.

## Origin

Started from [xOneSH/pq-demo](https://github.com/xOneSH/pq-demo) (MIT): its build setup, contract compiler script
and noble-based signature module. HybridAccountV3 and PrecompileVerifier come from our
xdc-wallet work. The 3D view uses three.js (MIT) and the Hanken Grotesk font (OFL).
