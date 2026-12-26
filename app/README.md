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
| `HybridAccountV4` | one transaction may use 38M gas | V3 plus a daily limit, held payments and an emergency freeze |
| `HybridAccountV3` | fees are not capped | tests its own keys at creation, can change signers, batches, contract calls |
| `HybridAccountCompact` (377 bytes) | the RPC caps one transaction's fee | payments only, the page tests the keys by simulation before funding |
| `HybridAccountV4` or `V3` + `FalconVerifier` | no precompile and no fee cap | the same, with Falcon checked by a contract (3 to 6 million gas a payment) |
| view only | no precompile and a fee cap | live 3D view |

Measured 2026-12-26:

| Chain | Wallet | Post-quantum signatures |
|---|---|---|
| **20236** (the page opens here, [live stats](https://skynet.xdcindia.com/stats?net=20236)) | V4 | Falcon-512, Falcon-1024 (in a contract: the chain has no precompile) |
| 5056 | V3 | ML-DSA-65, SLH-DSA-128s |
| 5058, 5059 | Compact | ML-DSA-65, SLH-DSA-128s |
| 5051 to 5055 | view only | - |

20200, 20220 and 5061 have no RPC the app can reach. 5057 and 5060 could not be set up that day. Run the
setup again when a chain changes.

On 20236 creating a V4 wallet costs 8.4M gas with Falcon-512 and 11.3M with Falcon-1024. A payment costs
2.8M and 5.7M. `scripts/check-live.ts 20236` passes 45 of 45 for V4 and for V3.

## Wallet address, backup words, key changes (v4)

On chains where setup deployed a `HybridDeployer`, a new wallet gets its keys from a 32-byte secret shown
as 24 backup words, and its address is known before the wallet exists: "Get my address first" shows it
(0x and xdc forms), money can be received there, and the wallet is created on the first payment. The
address is `CREATE2(deployer, salt(chain, owner, signers, index), creation code with an empty proof)`; the
setup proof is handed over by `deployWithProof` during creation, and is still checked. Restoring from the
words recomputes the same keys and address (`src/backup.ts`, `src/address.ts`, the same arithmetic as
`../wallet_backup.py` and `../wallet_address.py`). `npm run check:address` checks the app against the
vectors in `../fixtures/` that `python test_address.py --vectors` produced on a real HybridDeployer.

"Change keys" proposes a new key set (the next generation of the same words), waits the one-hour delay,
then applies it; "Recovery" turns recovery on, stops a recovery someone else started, and finishes one
you started from a recovery file (via "Restore from a backup file").

Setup records each chain's genesis hash. When it changes the chain was reset (5051 was, on 2026-12-21, to
genesis `0x71de9583...fe8a`): setup deploys everything again, and the page tells users whose saved wallet
was made on the old chain. A scheme marked `deprecated` (`src/schemes.ts`, or `deprecated` in a chain's
state file) makes the page warn and open "Change keys"; moving away from it is never blocked.

`AA_DIR=... OZ_DIR=... npm run compile` also builds the ERC-4337 v0.7 EntryPoint; setup then deploys it on
chains that have neither the canonical one nor ours (it is NOT at the canonical address, tell bundlers).
App wallets keep ERC-4337 off.

## Run it

Needs Node 24+.

```bash
npm install && npm run build
node scripts/setup-chain.ts all                  # every chain in src/chains.ts, safe to repeat
node scripts/setup-chain.ts 1234 http://host:8545 # any other chain (its faucet uses the public dev key)
node server/server.ts 20221                      # then open http://localhost:20221/#20236
node scripts/check-live.ts 20236                 # full check with real transactions
node scripts/check-v4.ts 20236 http://localhost:20221 --wait  # limit, hold, freeze, escape (takes over an hour)
node scripts/check-faults.ts 20236               # payments stay correct when the node is flaky
./start.sh                                       # macOS: run as a background service that starts at login
```

The server listens on localhost only, unless `LAN=1` opens it to the local network. Behind a proxy such as
`tailscale serve`, put the extra host name in `APP_HOSTS`.

On a chain run by several clients, use `scripts/compare-clients.ts` before and `scripts/compare-heads.ts` after the
first wallet.

## Limits

- Every visitor from another machine gets 30 requests a second, 8 heavy ones, and 12 faucet payments an hour.

- Keys sit unencrypted in the browser, and the key backup file is plain text.
- All keys are required. Recovery is off until you turn it on (Recovery, 7-day wait your current keys can
  stop). The recovery keys use the same verifier contracts as the wallet, so they do not help against a
  broken verifier, only against lost keys.
- Recovery keys come from their own 24 words, in a file that is downloaded once and never stored here.
- After a recovery, the new backup words alone no longer find the wallet (its address came from the old
  keys): keep the backup file too.
- Never fund the wallet's ECDSA key address and never sign an EIP-7702 delegation with it: that key alone
  is not quantum-safe, and only the contract applies the post-quantum check.
- The vote type shown for a chain is recognised by the size of one vote.
- The dots on a block count the votes. They do not say which validator signed.

## Origin

Started from [xOneSH/pq-demo](https://github.com/xOneSH/pq-demo) (MIT): its build setup, contract compiler script
and noble-based signature module. HybridAccountV3 and PrecompileVerifier come from our
xdc-wallet work. The 3D view uses three.js (MIT) and the Hanken Grotesk font (OFL).
