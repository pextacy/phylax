# AI usage

Phylax is an AI-native build: it was built with an AI coding agent, and AI also runs inside the product. This file says what the AI did, what the human did, and how the work was checked.

## Tools

- **Claude Code** (Anthropic's agentic coding tool, running Claude models) wrote most of the code, tests and documentation. It ran commands in the repository and on the QoreChain testnet.
- **Subagents** inside Claude Code ran parallel, independent security reviews of the contracts and the TypeScript.
- **Inside the product:** the Warden agent can plan with Claude through the Anthropic API ([warden/src/brain.ts](warden/src/brain.ts)). It is a tool-use loop whose tools can only propose payments. The on-chain account limits decide, so the LLM is treated as untrusted.

## Workflow

1. **Rules and plan (human).** The owner wrote the goals, the categories to enter and the working rules in [docs/](docs). Among the rules:
   - no commit or push without approval;
   - no secrets on disk;
   - no real-money transactions;
   - tests written in the final phase.
2. **Research (AI, checked by the human).** The agent read QoreChain's documentation and the Build Before Q-Day kit, then wrote down the precompile interfaces, the scoped-EVM-window rules and the category requirements in [docs/DOCS.md](docs/DOCS.md).
3. **Build (AI).** The agent wrote:
   - the Solidity contracts and the TypeScript core;
   - the CLIs, the agent and the watchtower;
   - the web app.
   
   It ran each piece against the testnet as it went.
4. **Test (AI).** 402 Foundry tests and 96 TypeScript tests. They include local-chain (anvil) tests that check the client-side encodings against the deployed bytecode, and end-to-end demo scripts that run every flow on the testnet with real ML-DSA-87 signatures.
5. **Review (AI, two passes).**
   - Five parallel reviewers audited the contracts and the TypeScript.
   - Two more independent reviewers then checked the fixes for regressions.
   - Every confirmed finding was fixed with a regression test, and the contracts were redeployed.
   - Examples of what this caught:
     - an agent could bank token allowances past its limits;
     - a rogue recovery guardian could block a recovery;
     - an escrow seller could deliver late and block the buyer's refund;
     - the recipient-card size limit made Seal unusable on the testnet.
6. **Decisions and approvals (human).** The owner:
   - chose the direction;
   - decided to cut 34 contracts that no app flow used;
   - asked for the security audit and the visual redesign;
   - approved deployments and publishing.
7. **Keys and funds (human).** The owner created the testnet identities (kept in the macOS keychain), funded them from the faucet and held all keys. The AI never had a mnemonic in a file.

## Human contribution

- product direction and the choice of categories;
- the working rules;
- review of the AI's output and decisions on trade-offs;
- key custody and faucet funding;
- the QCAI audit runs on the QoreChain dashboard;
- the demo videos;
- the final submission.

## How AI output was checked

- **Tests:** every contract change has Foundry tests, and the client encodings are checked against the deployed bytecode.
- **Live runs:** every flow ran end to end on the testnet, and the transactions are linked in each README.
- **Security reviews:** independent AI reviewers looked at each change, and every finding was confirmed with a proof-of-concept test before it was fixed.
- **No cryptography of our own:** ML-DSA-87, ML-KEM-1024, hybrid transactions and sealed envelopes come from QoreChain's packages and audited libraries.
