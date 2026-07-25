import "dotenv/config";

import path from "node:path";
import { fileURLToPath } from "node:url";

import hardhatToolboxViem from "@nomicfoundation/hardhat-toolbox-viem";
import { configVariable, defineConfig } from "hardhat/config";

const projectRoot = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  plugins: [hardhatToolboxViem],
  solidity: {
    version: "0.8.30",
    path: path.join(projectRoot, "node_modules/solc/soljson.js"),
    settings: {
      evmVersion: "osaka",
      optimizer: {
        enabled: true,
        runs: 10_000,
      },
      viaIR: true,
    },
  },
  networks: {
    hardhatMainnet: {
      type: "edr-simulated",
      chainType: "l1",
      hardfork: "osaka",
    },
    arcTestnet: {
      type: "http",
      chainType: "l1",
      chainId: 5_042_002,
      url: configVariable("ARC_TESTNET_RPC_URL"),
      accounts: [configVariable("ARC_DEPLOYER_PRIVATE_KEY")],
      timeout: 30_000,
    },
  },
});
