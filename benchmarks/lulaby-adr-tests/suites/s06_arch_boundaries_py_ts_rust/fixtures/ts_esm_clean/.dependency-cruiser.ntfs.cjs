/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: "no-circular",
      severity: "error",
      from: {},
      to: { circular: true }
    },
    {
      name: "domain-must-not-depend-on-outer-layers-ntfs-hardened",
      severity: "error",
      from: { path: "^(?i:src/domain/)" },
      to: { path: "^(?i:src/(application|infra)/)" }
    },
    {
      name: "application-must-not-depend-on-infra-ntfs-hardened",
      severity: "error",
      from: { path: "^(?i:src/application/)" },
      to: { path: "^(?i:src/infra/)" }
    }
  ],
  options: {
    tsPreCompilationDeps: true,
    tsConfig: { fileName: "tsconfig.json" }
  }
};
