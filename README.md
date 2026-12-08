# Base<>Solana Bridge — stranding, validation and payment-binding cells (STRAND / S7 / S6 / S8)

Targets: Base Bridge `0x3eff766C76a1be2Ce1aCF2B69c78bCae257D5188`,
BridgeValidator `0xAF24c1c24Ff3BF1e6D882518120fC25442d6794B`, Solana
bridge program `HNCne2FkVaNghhjKXapxJzPaBvAKDG1Ge3gqhZyfVWLM`, relayer
program `g1et5VenhfJHJwsdJsDbxWZuotD5H4iELNG61kS4fb9` (Tier 1 asset
"Base <> Solana Bridge", Cantina Coinbase bounty).

## STRAND — bridged funds strand permanently, no refund path

Three classes share one root gap: neither program can return funds for
a message whose destination execution can never succeed.

1. Transfer-plus-call messages execute atomically on both sides. A
   permanently reverting call rolls back the transfer leg; every retry
   fails identically; there is no transfer-only retry. The source side
   has already burned or locked the funds. Cells: EVM
   `test_B3b_transferAndCallBrick`; Solana **C56** (failing ix reverts
   transfer, recipient balance 0, `executed=false`).
2. `bridge_spl` accepts any `remote_token` without validation. Ten live
   pairs hold locks under remote addresses that can never finalize on
   Base (largest: 10,000,000 tokens, 6-decimal display, under the Base
   USDC remote; 40.0 and 0.04 JitoSOL). Wrapped mints are PDAs derived
   from registration metadata, so a locked mint can never become a
   registered pair.
3. 28 proven Base-to-Solana messages name a funded system wallet as
   the token recipient (`to`); finalize requires a token account, so
   these can never execute (2.5 FLOCK; 12,609 and 4,472 tokens
   6-decimal; 3.876 TEST 18-decimal). 24.33 SOL of rent is locked
   forever in message/root accounts (no close instructions).

Display values overstate real value for some pairs; the defect is the
irreversibility. Fix: execute the transfer leg independently of the
attached call; validate the remote pair and recipient shape where
possible; add a recourse path (refund or close).

## S7 — SVMLib.validateIxs does not range-check signer/writable bytes

Base `SVMLib.validateIxs` counts signers with `uint8(acct[last]) == 1`
and never requires the signer or writable bytes to be 0 or 1;
`serializeIx` copies the serialized accounts verbatim into the Borsh
message bytes. A signer byte of 2 passes Base validation (counted as a
non-signer), funds lock or burn, and Solana `prove_message` then
rejects the message with Borsh `Invalid bool representation: 2`
(Solana cell **C43**, executed against the deployed binary). The
message can never be proven; the escrow strands with no refund path.
Residual of Cantina Report 1 finding 3.4.19 (the fix replaced `& 1`
masking with an `== 1` comparison but added no range validation).
Fix: require both bytes to be 0 or 1 in `validateIxs`.

## S6 — zero-validation config panics

The bridge guardian can set `gas_target` to 0 (`set_gas_target` has no
validation; cell **C52**). After the EIP-1559 window expires with usage
recorded, the fee calculation divides by the target and panics with
`attempt to divide by zero`, blocking every `bridge_*` instruction
until the guardian corrects it (cell **C38b**). The base_relayer
program validates none of its config: denominator 0 and target 0 both
panic `pay_for_relay` (cell **C57**). Distinct from Report 1 finding
3.2.3, which covered denominator/window/gas-cost-scaler-dp/block
interval — `gas_target` was not covered. Fix: require `gas_target > 0`
and add relayer config validation.

## S8 — base_relayer payments not bound to message or gas limit

`pay_for_relay` takes the outgoing message as a bare pubkey and never
loads or validates the account. Payments for nonexistent outgoing
messages succeed, and duplicate payments succeed (cell **C48**; live
census: 4,295 MessageToRelay accounts vs 4,291 distinct outgoing
messages). No refund or close path; 5.500 SOL of MessageToRelay rent is
locked live. The paid `gas_limit` is also not bound to execution: the
Base message hash validated by BridgeValidator excludes `gasLimit`, so
a failed Base execution strands the payment. Fix: require the outgoing
message account to exist and be bridge-owned, reject duplicates, bind
the paid gas limit into the executed message, allow refund on failure.

## Run

```
cd evm && forge test        # Base fork, 12/12 PASS
cd ../solana && npm install && node cells.mjs   # LiteSVM, 61/61 PASS
```

`bridge.so` / `base_relayer.so` are dumps of the deployed mainnet
binaries. No mainnet transactions are sent. Full cell table:
`solana/cell_table.md`.
