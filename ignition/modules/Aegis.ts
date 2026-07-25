import { buildModule } from "@nomicfoundation/hardhat-ignition/modules";

const AegisModule = buildModule("AegisModule", (module) => {
  const admin = module.getParameter("admin");
  const controller = module.getParameter("controller");
  const verifierOne = module.getParameter("verifierOne");
  const verifierTwo = module.getParameter("verifierTwo");
  const policyHash = module.getParameter("policyHash");
  const threshold = module.getParameter("threshold", 2);
  const maxAttestationLifetime = module.getParameter("maxAttestationLifetime", 300);

  const registry = module.contract("AegisVerifierRegistry", [
    admin,
    [verifierOne, verifierTwo],
    threshold,
  ]);

  const guard = module.contract("AegisPolicyGuard", [
    admin,
    controller,
    registry,
    policyHash,
    maxAttestationLifetime,
  ]);

  return { registry, guard };
});

export default AegisModule;
