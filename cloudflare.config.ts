// From the repository root, validate with `cf deploy ./site --dry-run`.
// Only the contents of site/ belong in this public Worker.
export default {
  worker: {
    name: "siliconforge-tech",
    compatibilityDate: "2025-12-01",
    domains: ["siliconforge.tech"],
    workersDev: false,
    previewUrls: false,
    assets: {
      htmlHandling: "auto-trailing-slash",
      notFoundHandling: "404-page",
    },
  },
} as const;
