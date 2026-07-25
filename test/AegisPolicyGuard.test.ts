import assert from "node:assert/strict";
import { describe, it } from "node:test";

import { network } from "hardhat";
import { encodeFunctionData, keccak256, toHex, type Address, type Hex } from "viem";

import {
  attestationDomain,
  buildAttestation,
  executionAttestationTypes,
  sortSignatures,
} from "../src/attestation.js";
import type { ExecutionAttestation } from "../src/types.js";

const { viem, networkHelpers } = await network.create();

async function deployFixture() {
  const wallets = await viem.getWalletClients();
  assert.ok(wallets.length >= 6, "Hardhat must expose at least six test accounts");

  const admin = wallets[0]!;
  const controller = wallets[1]!;
  const verifierOne = wallets[2]!;
  const verifierTwo = wallets[3]!;
  const verifierThree = wallets[4]!;
  const outsider = wallets[5]!;
  const verifiers = [verifierOne, verifierTwo, verifierThree];

  const registry = await viem.deployContract("AegisVerifierRegistry", [
    admin.account.address,
    verifiers.map(({ account }) => account.address),
    2,
  ]);
  const policyHash = keccak256(toHex("aegis-test-policy-v1"));
  const guard = await viem.deployContract("AegisPolicyGuard", [
    admin.account.address,
    controller.account.address,
    registry.address,
    policyHash,
    300,
  ]);
  const target = await viem.deployContract("MockTarget");
  const chainId = await (await viem.getPublicClient()).getChainId();

  return {
    admin,
    controller,
    verifiers,
    outsider,
    registry,
    guard,
    target,
    policyHash,
    chainId,
  };
}

type Fixture = Awaited<ReturnType<typeof deployFixture>>;

async function fixture(): Promise<Fixture> {
  return networkHelpers.loadFixture(deployFixture);
}

function targetCall(target: Fixture["target"], value = 42n): Hex {
  return encodeFunctionData({
    abi: target.abi,
    functionName: "setValue",
    args: [value],
  });
}

async function currentTimestamp(): Promise<number> {
  const block = await (await viem.getPublicClient()).getBlock();
  return Number(block.timestamp);
}

async function makeAttestation(
  setup: Fixture,
  callData: Hex,
  overrides: Partial<ExecutionAttestation> = {},
): Promise<ExecutionAttestation> {
  const now = await currentTimestamp();
  return {
    ...buildAttestation(
      {
        account: setup.guard.address,
        target: setup.target.address,
        value: 0n,
        data: callData,
      },
      setup.policyHash,
      1n,
      now,
      now + 120,
    ),
    ...overrides,
  };
}

async function sign(
  setup: Fixture,
  attestation: ExecutionAttestation,
  signers = setup.verifiers.slice(0, 2),
): Promise<Hex[]> {
  const signatures = await Promise.all(
    signers.map((signer) =>
      signer.signTypedData({
        account: signer.account,
        domain: attestationDomain(setup.chainId, setup.guard.address),
        types: executionAttestationTypes,
        primaryType: "ExecutionAttestation",
        message: attestation,
      }),
    ),
  );

  return sortSignatures(setup.chainId, setup.guard.address, attestation, signatures);
}

async function expectCustomError(promise: Promise<unknown>, name: string): Promise<void> {
  await assert.rejects(promise, new RegExp(name));
}

describe("AegisPolicyGuard", () => {
  it("executes the exact quorum-approved call", async () => {
    const setup = await fixture();
    const callData = targetCall(setup.target, 77n);
    const attestation = await makeAttestation(setup, callData);
    const signatures = await sign(setup, attestation);

    await setup.guard.write.execute!([attestation, callData, signatures], {
      account: setup.controller.account,
    });

    assert.equal(await setup.target.read.storedValue!(), 77n);
    const lastCaller = (await setup.target.read.lastCaller!()) as Address;
    assert.equal(lastCaller.toLowerCase(), setup.guard.address.toLowerCase());
    assert.equal(await setup.guard.read.usedNonces!([attestation.nonce]), true);
  });

  it("rejects mutated calldata and leaves the nonce unused", async () => {
    const setup = await fixture();
    const attestedCall = targetCall(setup.target, 7n);
    const mutatedCall = targetCall(setup.target, 8n);
    const attestation = await makeAttestation(setup, attestedCall);

    await expectCustomError(
      setup.guard.write.execute!([attestation, mutatedCall, await sign(setup, attestation)], {
        account: setup.controller.account,
      }),
      "CalldataHashMismatch",
    );
    assert.equal(await setup.guard.read.usedNonces!([attestation.nonce]), false);
  });

  it("rejects nonce replay", async () => {
    const setup = await fixture();
    const callData = targetCall(setup.target);
    const attestation = await makeAttestation(setup, callData);
    const signatures = await sign(setup, attestation);

    await setup.guard.write.execute!([attestation, callData, signatures], {
      account: setup.controller.account,
    });
    await expectCustomError(
      setup.guard.write.execute!([attestation, callData, signatures], {
        account: setup.controller.account,
      }),
      "NonceAlreadyUsed",
    );
  });

  it("rejects insufficient, unauthorized, duplicate, and unsorted signatures", async () => {
    const setup = await fixture();
    const callData = targetCall(setup.target);
    const attestation = await makeAttestation(setup, callData);

    await expectCustomError(
      setup.guard.write.execute!(
        [attestation, callData, await sign(setup, attestation, [setup.verifiers[0]!])],
        { account: setup.controller.account },
      ),
      "QuorumNotMet",
    );

    await expectCustomError(
      setup.guard.write.execute!(
        [
          attestation,
          callData,
          await sign(setup, attestation, [setup.verifiers[0]!, setup.outsider]),
        ],
        { account: setup.controller.account },
      ),
      "UnauthorizedVerifier",
    );

    const oneSignature = await sign(setup, attestation, [setup.verifiers[0]!]);
    await expectCustomError(
      setup.guard.write.execute!([attestation, callData, [oneSignature[0]!, oneSignature[0]!]], {
        account: setup.controller.account,
      }),
      "SignaturesNotStrictlySorted",
    );

    const sorted = await sign(setup, attestation);
    await expectCustomError(
      setup.guard.write.execute!([attestation, callData, [...sorted].reverse()], {
        account: setup.controller.account,
      }),
      "SignaturesNotStrictlySorted",
    );
  });

  it("rejects stale, premature, overlong, and wrong-policy attestations", async () => {
    const setup = await fixture();
    const callData = targetCall(setup.target);
    const now = await currentTimestamp();

    for (const [name, overrides] of [
      ["AttestationExpired", { validAfter: now - 60, validUntil: now - 1 }],
      ["AttestationNotYetValid", { validAfter: now + 60, validUntil: now + 120 }],
      ["AttestationLifetimeExceeded", { validAfter: now, validUntil: now + 301 }],
      ["InvalidPolicy", { policyHash: keccak256(toHex("wrong-policy")) }],
    ] as const) {
      const attestation = await makeAttestation(setup, callData, overrides);
      await expectCustomError(
        setup.guard.write.execute!([attestation, callData, await sign(setup, attestation)], {
          account: setup.controller.account,
        }),
        name,
      );
    }
  });

  it("binds signatures to the guard address and chain", async () => {
    const setup = await fixture();
    const callData = targetCall(setup.target);
    const attestation = await makeAttestation(setup, callData);

    const wrongSigner = setup.verifiers[0]!;
    const wrongDomainSignature = await wrongSigner.signTypedData({
      account: wrongSigner.account,
      domain: attestationDomain(
        setup.chainId + 1,
        "0x000000000000000000000000000000000000dEaD" as Address,
      ),
      types: executionAttestationTypes,
      primaryType: "ExecutionAttestation",
      message: attestation,
    });

    await expectCustomError(
      setup.guard.write.execute!(
        [attestation, callData, [wrongDomainSignature, wrongDomainSignature]],
        { account: setup.controller.account },
      ),
      "UnauthorizedVerifier|SignaturesNotStrictlySorted",
    );
  });

  it("allows only the controller and honors the emergency pause", async () => {
    const setup = await fixture();
    const callData = targetCall(setup.target);
    const attestation = await makeAttestation(setup, callData);
    const signatures = await sign(setup, attestation);

    await expectCustomError(
      setup.guard.write.execute!([attestation, callData, signatures], {
        account: setup.outsider.account,
      }),
      "UnauthorizedController",
    );

    await setup.guard.write.pause!([], { account: setup.admin.account });
    await expectCustomError(
      setup.guard.write.execute!([attestation, callData, signatures], {
        account: setup.controller.account,
      }),
      "EnforcedPause",
    );
  });

  it("rolls back nonce consumption when the target reverts", async () => {
    const setup = await fixture();
    const callData = encodeFunctionData({
      abi: setup.target.abi,
      functionName: "alwaysReverts",
    });
    const attestation = await makeAttestation(setup, callData);

    await expectCustomError(
      setup.guard.write.execute!([attestation, callData, await sign(setup, attestation)], {
        account: setup.controller.account,
      }),
      "TargetCallFailed",
    );
    assert.equal(await setup.guard.read.usedNonces!([attestation.nonce]), false);
  });

  it("forwards the exact native value held by the guard", async () => {
    const setup = await fixture();
    const callData = targetCall(setup.target, 5n);
    const attestation = await makeAttestation(setup, callData, { value: 9n, nonce: 2n });

    await setup.admin.sendTransaction({
      account: setup.admin.account,
      to: setup.guard.address,
      value: 9n,
    });
    await setup.guard.write.execute!([attestation, callData, await sign(setup, attestation)], {
      account: setup.controller.account,
    });

    assert.equal(await setup.target.read.lastNativeValue!(), 9n);
  });

  it("lets only the owner rotate security configuration", async () => {
    const setup = await fixture();
    const nextPolicy = keccak256(toHex("aegis-test-policy-v2"));

    await expectCustomError(
      setup.guard.write.setController!([setup.outsider.account.address], {
        account: setup.outsider.account,
      }),
      "OwnableUnauthorizedAccount",
    );

    await setup.guard.write.setController!([setup.outsider.account.address], {
      account: setup.admin.account,
    });
    await setup.guard.write.setActivePolicyHash!([nextPolicy], {
      account: setup.admin.account,
    });
    await setup.guard.write.setMaxAttestationLifetime!([60], {
      account: setup.admin.account,
    });
    await setup.guard.write.setVerifierRegistry!([setup.registry.address], {
      account: setup.admin.account,
    });

    assert.equal(
      ((await setup.guard.read.controller!()) as Address).toLowerCase(),
      setup.outsider.account.address.toLowerCase(),
    );
    assert.equal(await setup.guard.read.activePolicyHash!(), nextPolicy);
    assert.equal(await setup.guard.read.maxAttestationLifetime!(), 60);

    await expectCustomError(
      setup.guard.write.setController!(["0x0000000000000000000000000000000000000000"], {
        account: setup.admin.account,
      }),
      "InvalidAddress",
    );
    await expectCustomError(
      setup.guard.write.setMaxAttestationLifetime!([0], { account: setup.admin.account }),
      "InvalidValidityWindow",
    );
  });
});

describe("AegisVerifierRegistry", () => {
  it("tracks verifier membership and quorum updates", async () => {
    const setup = await fixture();

    assert.equal(await setup.registry.read.verifierCount!(), 3);
    assert.equal(await setup.registry.read.threshold!(), 2);
    assert.equal(
      await setup.registry.read.isVerifier!([setup.verifiers[0]!.account.address]),
      true,
    );

    await setup.registry.write.setVerifier!([setup.outsider.account.address, true], {
      account: setup.admin.account,
    });
    assert.equal(await setup.registry.read.verifierCount!(), 4);

    await setup.registry.write.setThreshold!([3], { account: setup.admin.account });
    assert.equal(await setup.registry.read.threshold!(), 3);

    await setup.registry.write.setVerifier!([setup.outsider.account.address, false], {
      account: setup.admin.account,
    });
    assert.equal(await setup.registry.read.verifierCount!(), 3);
  });

  it("rejects impossible quorum and unsafe verifier changes", async () => {
    const setup = await fixture();

    await expectCustomError(
      setup.registry.write.setThreshold!([0], { account: setup.admin.account }),
      "InvalidThreshold",
    );
    await expectCustomError(
      setup.registry.write.setThreshold!([4], { account: setup.admin.account }),
      "InvalidThreshold",
    );
    await expectCustomError(
      setup.registry.write.setVerifier!([setup.verifiers[0]!.account.address, true], {
        account: setup.admin.account,
      }),
      "VerifierAlreadyInState",
    );

    await setup.registry.write.setThreshold!([3], { account: setup.admin.account });
    await expectCustomError(
      setup.registry.write.setVerifier!([setup.verifiers[0]!.account.address, false], {
        account: setup.admin.account,
      }),
      "RemovalBreaksQuorum",
    );
    await expectCustomError(
      setup.registry.write.setVerifier!([setup.outsider.account.address, true], {
        account: setup.outsider.account,
      }),
      "OwnableUnauthorizedAccount",
    );
  });
});
