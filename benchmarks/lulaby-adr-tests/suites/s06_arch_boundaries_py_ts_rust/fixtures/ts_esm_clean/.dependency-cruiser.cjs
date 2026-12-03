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
      name: "domain-must-not-depend-on-outer-layers",
      severity: "error",
      from: { path: "^src/domain/" },
      to: { path: "^src/(application|infra)/" }
    },
    {
      name: "application-must-not-depend-on-infra",
      severity: "error",
      from: { path: "^src/application/" },
      to: { path: "^src/infra/" }
    }
  ],
  options: {
    tsPreCompilationDeps: true,
    tsConfig: { fileName: "tsconfig.json" }
  }
};
