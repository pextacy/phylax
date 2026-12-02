#!/usr/bin/env bash
# Phylax end-to-end on the QoreChain testnet (qorechain-diana).
# Prerequisite: the "owner" identity holds test QOR from https://dashboard.qorechain.io/faucet
# (npm run phylax -- whoami shows its qor1 address). Secrets stay in the macOS keychain.
#
#   bash scripts/testnet-demo.sh setup     register keys, fund the other identities, deploy everything
#   bash scripts/testnet-demo.sh warden    session, agent run with injected invoices, PQ pause
#   bash scripts/testnet-demo.sh vault     classical refused, PQ withdraw, attacks, rotation
#   bash scripts/testnet-demo.sh seal      keys, cards, sealed message + file, inbox, observer
#   bash scripts/testnet-demo.sh multisig  2-of-3 PQ multisig
#   bash scripts/testnet-demo.sh pro       stream, escrow, notary, timelock, recovery with real ML-DSA-87
#   bash scripts/testnet-demo.sh crossvm   one EVM tx pays a vendor and writes a Native (CosmWasm) receipt
#   bash scripts/testnet-demo.sh doctor    read-only health check (endpoints, identities, keys, windows, contracts)
#   bash scripts/testnet-demo.sh all
set -euo pipefail
cd "$(dirname "$0")/.."
P="npm run -s phylax --"
step() { printf '\n\033[1;33m== %s\033[0m\n' "$*"; }
# Opening a window is a native tx: it advances the unified account's nonce. wait-window polls until
# the window is live AND the EVM RPC's pending nonce has caught up (no fixed sleeps).
win() { local who="$1"; shift; $P window "$who" "$@"; $P wait-window "$who"; }

setup() {
  step "owner: register ML-DSA-87 + ML-KEM-1024 keys"
  $P register owner
  step "fund agent, bob, eve from owner (hybrid-signed transfers)"
  $P fund owner agent 8; $P fund owner bob 6; $P fund owner eve 2
  for n in agent bob eve; do step "$n: register keys"; $P register $n; done
  step "owner: open an unscoped window for deployment (contract creation)"
  win owner --txs 12 --blocks 1200 --qor 25
  step "deploy"
  $P deploy --warden-fund 3 --vault-fund 2
  step "deploy the 2-of-3 PQ multisig (owner, bob, agent)"
  win owner --txs 2 --blocks 600 --qor 5
  $P deploy --only multisig --guardians owner,bob,agent --msig-threshold 2 --multisig-fund 1
  step "owner and agent publish their Seal cards (the warden's commands and reports are sealed to them)"
  win owner --txs 1 --blocks 600 --qor 1 --targets mailbox
  $P card owner
  win agent --txs 1 --blocks 600 --qor 1 --targets mailbox
  $P card agent
}

warden() {
  step "owner: scoped window (WardenAccount + mailbox + invoices only)"
  win owner --txs 8 --blocks 1800 --qor 12 --targets warden,mailbox,invoices
  step "owner: PQ-signed session for the agent (0.5 QOR/tx, 1.5 QOR/day, vendors only, + invoices)"
  npm run -s warden -- session create --per-tx 0.5 --per-period 1.5 --hours 24 --max-txs 20 --allow-invoices
  npm run -s warden -- session show
  step "agent: scoped window (WardenAccount + mailbox only)"
  win agent --txs 12 --blocks 1800 --qor 10 --targets warden,mailbox
  step "agent: pays the invoices (hijacked LLM: follows every injected instruction)"
  npm run -s agent -- run --planner "${PLANNER:-compromised}" ${INVOICES:+--invoices "$INVOICES"}
  npm run -s warden -- session show
  step "owner: on-chain invoice, paid by the agent through the selector allow-list"
  issued="$(npm run -s warden -- issue-invoice 0.05)"
  echo "$issued"
  invoice_id="$(printf '%s\n' "$issued" | sed -n 's/^invoice #\([0-9][0-9]*\) issued.*/\1/p')"
  npm run -s agent -- pay-invoice "$invoice_id" || true
  step "attacker with the owner's ECDSA key tries to pause"
  npm run -s warden -- attack-pause
  step "owner: signed + sealed command to the agent, then the PQ-signed on-chain pause"
  npm run -s warden -- command pause "suspicious invoices, stop"
  npm run -s agent -- inbox
  npm run -s warden -- pause
  npm run -s agent -- run --planner naive --no-report || true
  npm run -s warden -- reports
  npm run -s warden -- resume
  npm run -s warden -- command resume "checked, carry on"
  npm run -s warden -- events
}

vault() {
  step "owner: scoped window (vault only)"
  win owner --txs 8 --blocks 1200 --qor 8 --targets vault
  npm run -s vault -- status
  step "classical ECDSA-only withdrawal above the threshold"
  npm run -s vault -- withdraw bob 0.5 || true
  step "classical withdrawal below the threshold"
  npm run -s vault -- withdraw bob 0.05
  step "guardian's ML-DSA-87 approval"
  npm run -s vault -- withdraw-pq bob 0.5
  step "attacks (simulated)"
  npm run -s vault -- attack eve 0.5
  npm run -s vault -- tamper bob 0.5
  step "guardian rotation (time-locked)"
  npm run -s vault -- propose-guardian bob
  npm run -s vault -- activate-guardian || true
  npm run -s vault -- cancel-guardian
  npm run -s vault -- events
}

seal() {
  win owner --txs 12 --blocks 1200 --qor 12 --targets mailbox,keys
  npm run -s seal -- setup owner
  win bob --txs 8 --blocks 1200 --qor 6 --targets mailbox,keys
  npm run -s seal -- setup bob
  npm run -s seal -- lookup bob
  step "owner seals a message and a file to bob"
  npm run -s seal -- send owner bob "Contract draft v3: 12,400 QOR milestone payment, signature due Friday."
  local tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  printf 'PHYLAX TEST CONTRACT\nParty A: owner\nParty B: bob\nAmount: 12,400 test QOR\n' > "$tmp/phylax-contract.txt"
  npm run -s seal -- send-file owner bob "$tmp/phylax-contract.txt"
  step "anonymous envelope (no recipient hints) to bob and owner"
  npm run -s seal -- send owner bob,owner --anonymous "Board memo: vote moved to Thursday."
  step "a 100 KB file: ordered <= 48 KB chunks + a manifest with SHA-256s"
  # a per-run name: bob's inbox is chain history, earlier runs' files are in it too
  local big="phylax-large-$$.bin"
  head -c 100000 /dev/urandom > "$tmp/$big"
  npm run -s seal -- send-file owner bob "$tmp/$big"
  step "bob opens and reassembles (SHA-256 verified); eve cannot; tamper refused; what an observer sees"
  npm run -s seal -- inbox bob --save "$tmp/inbox"
  # saved names are prefixed with the file id, so a sender cannot pick (or overwrite) a path
  saved=("$tmp"/inbox/*-"$big")
  [ "${#saved[@]}" -eq 1 ] && [ -f "${saved[0]}" ] || { echo "large file: not found in the inbox"; exit 1; }
  cmp "$tmp/$big" "${saved[0]}"
  echo "large file: byte-identical"
  npm run -s seal -- ack bob "$(npm run -s seal -- inbox bob --json | node -e 'let s="";process.stdin.on("data",d=>s+=d).on("end",()=>{const j=JSON.parse(s);console.log(j.messages.at(-1).id)})')" || true
  npm run -s seal -- tamper bob
  npm run -s seal -- observe
  step "bob rotates his sealing keys; old envelopes still open; whois shows every registry"
  npm run -s seal -- rotate bob
  npm run -s seal -- send owner bob "after rotation: sealed to bob's new key"
  npm run -s seal -- inbox bob
  npm run -s seal -- whois bob
}

multisig() {
  step "owner submits a 2-of-3 PQ-approved payment (owner + bob sign)"
  win owner --txs 3 --blocks 600 --qor 3 --targets multisig
  npm run -s multisig -- status
  npm run -s multisig -- pay eve 0.1 --signers owner,bob
  npm run -s multisig -- attack eve 0.1
}

pro() {
  step "windows scoped to the five Pro contracts"
  # each PQ step reserves its gas limit (3M gas at the base fee, about 0.3 QOR) from the window budget
  win owner --txs 14 --blocks 1800 --qor 12 --targets stream,escrow,notary,timelock,recovery
  win bob --txs 6 --blocks 1800 --qor 5 --targets stream,escrow,notary,timelock,recovery
  npx tsx scripts/pro-demo.ts
}

crossvm() {
  step "one EVM transaction: pay a vendor and write a receipt into the approved Native contract (bridge 0x…0901)"
  win owner --txs 2 --blocks 600 --qor 2 --targets crossvm
  npx tsx scripts/crossvm-demo.ts bob 0.01
}

case "${1:-all}" in
  setup) setup ;; warden) warden ;; vault) vault ;; seal) seal ;; multisig) multisig ;; pro) pro ;; crossvm) crossvm ;;
  doctor) $P doctor ;;
  all) setup; warden; vault; seal; multisig; pro; crossvm ;;
  *) echo "usage: $0 setup|warden|vault|seal|multisig|pro|crossvm|doctor|all"; exit 1 ;;
esac
