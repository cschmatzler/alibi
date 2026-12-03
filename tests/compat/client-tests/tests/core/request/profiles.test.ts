import { expect } from "vitest";

import { authProfilePath, FIXTURE_PROFILES } from "../../../support/profiles";
import { compatScenario } from "../../../support/scenario";

// Every configuration profile the scenarios can address must be served by both
// fixture servers. A profile that exists on one side only would otherwise go
// unnoticed until a scenario happened to use it, and a scenario that compared
// two 404s would still pass.
const configuredProfiles = FIXTURE_PROFILES.filter(
  (profile) => profile !== "postgres-schema" || !!process.env.BETTER_AUTH_TEST_POSTGRES_URL,
);
// Give each cohort its own timeout and journal outcome while preserving the probe order.
const profilesPerCohort = 256;
const cohorts = Map.groupBy(configuredProfiles.entries(), ([index]) =>
  Math.floor(index / profilesPerCohort),
);
for (const [cohort, profiles] of cohorts) {
  compatScenario(
    `configured fixture profile cohort ${cohort + 1} is served by both runtimes`,
    async (ctx) => {
      // A repeated profile probe consumes its genuine rate policy twice. Reject
      // duplicate declarations before traffic can obscure this registry invariant.
      expect(new Set(FIXTURE_PROFILES).size).toBe(FIXTURE_PROFILES.length);

      const statuses: Record<string, number> = {};
      const missing: string[] = [];

      for (const [index, profile] of profiles) {
        // The installed runtime shares memory rate buckets across auth instances.
        // Give availability probes their own client, separate from scenario traffic.
        const response = await ctx.rawRequest({
          actor: "probe",
          path: `${authProfilePath(profile)}/ok`,
          method: "GET",
          headers: {
            "x-forwarded-for": `198.18.${Math.floor(index / 256)}.${index % 256}`,
            // Dynamic host policy without a fallback requires an allowed host.
            ...(profile === "generic-token-base-no-fallback" ? { host: "exact.fixture.test" } : {}),
            ...(profile === "captcha-turnstile-custom" ? { "x-captcha-response": "valid" } : {}),
          },
        });
        statuses[profile] = response.status;
        if (response.status !== 200) {
          missing.push(`${profile} -> ${response.status}`);
        }
      }

      expect(missing, `${ctx.baseURL} does not serve every declared profile`).toEqual([]);

      return { profiles: profiles.length, statuses };
    },
  );
}
