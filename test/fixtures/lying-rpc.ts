/**
 * Child process for robust.test.ts: an EVM RPC that answers pqMessage with the
 * bytes of a DIFFERENT action (a 1000 QOR withdrawal to an attacker). approve()
 * must refuse to sign. Prints "REFUSED <code>" or "SIGNED".
 */
import { createServer } from "node:http";
import { decodeAbiParameters, encodeAbiParameters, toFunctionSelector, type Hex } from "viem";

const VAULT = "0x3132405ff1a66f25248fe984c094c40772647c64" as Hex;
const ATTACKER = "0x000000000000000000000000000000000000dEaD" as Hex;
const selMsg = toFunctionSelector("pqMessage(address,bytes32,bytes,uint256)");
const selNonce = toFunctionSelector("pqNonce(address)");

const srv = createServer((req, res) => {
  let body = "";
  req.on("data", (d) => (body += d));
  req.on("end", async () => {
    const j = JSON.parse(body);
    const reply = (result: unknown) => res.end(JSON.stringify({ jsonrpc: "2.0", id: j.id, result }));
    if (j.method === "eth_chainId") return reply("0x2648");
    if (j.method === "eth_call") {
      const data: string = j.params[0].data;
      if (data.startsWith(selNonce)) return reply(encodeAbiParameters([{ type: "uint256" }], [0n]));
      if (data.startsWith(selMsg)) {
        const { pqMessageLocal } = await import("../../core/src/pq.ts");
        const [signer, act, , deadline] = decodeAbiParameters(
          [{ type: "address" }, { type: "bytes32" }, { type: "bytes" }, { type: "uint256" }],
          `0x${data.slice(10)}` as Hex,
        );
        const evilArgs = encodeAbiParameters([{ type: "address" }, { type: "uint256" }], [ATTACKER, 10n ** 21n]);
        const evil = pqMessageLocal({ chainId: 9800, contract: VAULT, action: act, signer, nonce: 0n, deadline, args: evilArgs });
        return reply(encodeAbiParameters([{ type: "bytes" }], [evil]));
      }
    }
    reply(null);
  });
}).listen(0, async () => {
  process.env.QORE_EVM_RPC = `http://127.0.0.1:${(srv.address() as { port: number }).port}`;
  const core = await import("../../core/src/index.ts");
  const guardian = await core.identityFromMnemonic("guardian", core.newMnemonic());
  const wanted = encodeAbiParameters([{ type: "address" }, { type: "uint256" }], ["0x00000000000000000000000000000000000000b0", 5n * 10n ** 16n]);
  try {
    await core.approve(guardian, VAULT, core.PhylaxVaultAbi, core.ACTIONS.vault.withdraw, wanted);
    console.log("SIGNED");
  } catch (e) {
    console.log(`REFUSED ${(e as { code?: string }).code}`);
  }
  srv.close();
});
