import { expect } from "vitest";

import { compatScenario } from "../../../support/scenario";

const colors = {
  background: "#203040",
  foreground: "#eeeeee",
  primary: "#304050",
  primaryForeground: "#bbbbbb",
  mutedForeground: "#aaaaaa",
  border: "#556677",
  destructive: "#663344",
  titleBorder: "#662233",
  titleColor: "#eeeecc",
  gridColor: "#445566",
  cardBackground: "#102030",
  cornerBorder: "#998877",
};
const size = {
  radiusSm: "6px",
  radiusMd: "7px",
  radiusLg: "8px",
  textSm: "12px",
  text2xl: "22px",
  text4xl: "32px",
  text6xl: "42px",
};
const font = { defaultFamily: "Georgia, serif", monoFamily: "Courier, monospace" };

const themes = [
  {
    name: "default",
    style: {},
    titleBorder: "var(--destructive)",
    fragments: ["--primary: black;", "--primary: white;"],
  },
  {
    name: "custom",
    style: { colors, size, font },
    titleBorder: colors.titleBorder,
    fragments: [
      `background: ${colors.cardBackground};`,
      `--corner-border: ${colors.cornerBorder};`,
      `--text-6xl: ${size.text6xl};`,
      `--radius: ${size.radiusSm};`,
      `font-family: ${font.defaultFamily};`,
      `--default-mono-font-family: ${font.monoFamily};`,
    ],
  },
  {
    name: "empty values",
    style: {
      colors: { background: "", titleBorder: "" },
      size: { textSm: "" },
      font: { defaultFamily: "" },
    },
    titleBorder: "var(--destructive)",
    fragments: ["--background: white;", "--text-sm: 0.875rem;", "font-family: -apple-system"],
  },
  {
    name: "partial",
    style: { colors: { primary: colors.primary }, size: { text2xl: size.text2xl } },
    titleBorder: "var(--destructive)",
    fragments: [
      `--primary: ${colors.primary};`,
      `--text-2xl: ${size.text2xl};`,
      "--text-6xl: 3rem;",
    ],
  },
];

const queries = ["", "SOME_ERROR", "auth-failed", "<invalid>"].flatMap((error) =>
  [
    undefined,
    "",
    "Unable to finish",
    "Please retry ✓",
    "<b>hello</b>",
    "&amp; &",
    "'quoted'",
    "line\r\nnext",
  ].map((description) => {
    const query = new URLSearchParams({ error });
    if (description !== undefined) query.set("error_description", description);
    return query.toString();
  }),
);

for (const theme of themes) {
  for (let mask = 0; mask < 8; mask++) {
    const disableBackgroundGrid = Boolean(mask & 1);
    const disableCornerDecorations = Boolean(mask & 2);
    const disableTitleBorder = Boolean(mask & 4);
    compatScenario(`error page ${theme.name} CSS with decoration flags ${mask}`, async (ctx) => {
      const response = await ctx.rawRequest({
        path: "/__test/api-error/pages",
        method: "POST",
        json: {
          style: {
            ...theme.style,
            disableBackgroundGrid,
            disableCornerDecorations,
            disableTitleBorder,
          },
          queries,
        },
      });
      expect(response.status).toBe(200);
      const pages = response.body as {
        status: number;
        location: string | null;
        contentType: string;
        html: string;
      }[];
      expect(pages).toHaveLength(queries.length);
      for (const [index, page] of pages.entries()) {
        expect(page).toMatchObject({ status: 200, location: null, contentType: "text/html" });
        for (const fragment of theme.fragments) expect(page.html).toContain(fragment);
        expect(page.html.includes("background-image: linear-gradient")).toBe(
          !disableBackgroundGrid,
        );
        expect(page.html.includes("<!-- Corner decorations -->")).toBe(!disableCornerDecorations);
        expect(page.html).toContain(
          `border: 2px solid ${disableTitleBorder ? "transparent" : theme.titleBorder};`,
        );
        const code = new URLSearchParams(queries[index]).get("error");
        expect(page.html).toContain(
          code === "SOME_ERROR" || code === "auth-failed" ? code : "UNKNOWN",
        );
      }
    });
  }
}

compatScenario("error page customization preserves explicit redirect precedence", async (ctx) => {
  const response = await ctx.rawRequest({
    path: "/__test/api-error/pages",
    method: "POST",
    json: {
      style: { colors },
      destination: "/problem?keep=value#section",
      queries: ["error=ACCESS_DENIED"],
    },
    expectedJson: [
      {
        status: 302,
        location: "/problem?keep=value&error=ACCESS_DENIED#section",
        contentType: null,
        html: "",
      },
    ],
  });
  expect(response.status).toBe(200);
});
