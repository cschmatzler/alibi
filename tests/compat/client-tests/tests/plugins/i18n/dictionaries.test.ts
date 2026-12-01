import { expect } from "vitest";

import { assertExactJsonModel } from "../../../support/assurance/exact-json";
import { compatScenario } from "../../../support/scenario";

// SHA-256 of each 1.7.29 dictionary with its keys in ascending order.
const checksums = {
  ar: "mGcO6CMEVcTIbL_JwGf_PfGuYyyNjEDO8wp3e9QvKXY",
  bn: "emp7I97gD5yUB68H5DiafFPxPEKLlF7pm9u4DnQRCBI",
  de: "EHO5yWTJ4-4lCRRBgxsKT1mWrGTVxUyrLii9rq71-Vg",
  en: "QbrlM1T0ag6IDkt9btYz-ICORwuEQO5DmtySyEOE33U",
  es: "vMaSwA2meBsORX-E1u1bamldq5lKFb3G-FkdXfsJFr0",
  fa: "5jyWG-UpFuiQlXRo2wKT6peLg1-yHb_BkgYUORs1id0",
  fr: "8gpqFy42SZx-8izAfAjVW9REKqSaC3xr5j3Sl7jor2s",
  hi: "NjvVgEeRRL_wbghSh3xcDiYVqvMSKR2ZYMKQYtRGdTs",
  id: "psvodTRNF7hMKwh_VamF09KS-WWHV6Imp8PY7yzy_kg",
  it: "2GN3xPWSLJNdmrDFKAVN8snvRP1hoaaKVnu6H6iMtCA",
  ja: "go3FDAPGIUxY29Jkf5KAy8ErXh8w1CNdjJRfX4_aQUA",
  ko: "A2-IIx69rBkVBkWv6Bzh8kI9dCo7OfRtAi__W9L8EJ8",
  nl: "LYSRxUYa5ypiEaqAM4g-qV-f2Swuqm66zky5q9d1bzk",
  pl: "3gDCvkI0OrhcLyP2ZGfuN0qtKvnN4uOUJj0aVR6ABAM",
  pt: "Hn_-eR1PAmqeMXWmYDkI13N7S7r-HrnTfud6r4-s2sY",
  ru: "157g_wpf1E7W0RKF3NJEan4qWw0NfqvWMGTvF_r1Nds",
  sv: "eM3UiGVkBec82aAhnBKO0H8VpfhkWitdLkoX8U_8teg",
  th: "Y74xq1xzomtcKmeC9RCXApaQ3uXY7lj0IO_YHJPgCUM",
  tr: "Go7SwouIqy9gt2EcfTXWgTvzpsDB6xk1_1-xEaPylMY",
  uk: "SuFBAcYB_5AZVkyZ-0j8AedZlS0Game4hNxzGvPbq38",
  vi: "HExo8D3WiDYJubtZfok9DqBzv48ut99uFnlho6lvASA",
  zh: "IGYBM2hsRX2YARLibyy2uDi8NtRnfh18381qlRiG_Vo",
};

compatScenario("i18n ships the complete published built-in dictionaries", async (ctx) => {
  return assertExactJsonModel(checksums, async () => {
    const response = await ctx
      .actor("dictionaries")
      .fetch(`${ctx.baseURL}/api/auth/__test/i18n/dictionaries`);
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")?.split(";")[0]).toBe("application/json");
    return response;
  });
});
