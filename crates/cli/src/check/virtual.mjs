function moduleUrl(body) {
  return `data:text/javascript;charset=utf-8,${encodeURIComponent(body)}`;
}

function assetModule(specifier) {
  const isUrl = /[?&]url(?:&|$)/.test(specifier);
  if (/[?&](?:worker|sharedworker)(?:&|$)/.test(specifier)) {
    return moduleUrl(isUrl ? 'export default ""' : "export default function () {}");
  }
  if (/\.wasm\?init\b/.test(specifier))
    return moduleUrl("export default async () => ({ exports: {} })");
  if (isUrl || /[?&](?:raw|inline)(?:&|$)/.test(specifier)) return moduleUrl('export default ""');
  const stylesheet = /\.(?:css|less|sass|scss|styl|stylus|pcss|postcss|sss)(?:$|\?)/;
  if (stylesheet.test(specifier)) {
    return moduleUrl(
      /\.module\.(?:css|less|sass|scss|styl|stylus|pcss|postcss|sss)(?:$|\?)/.test(specifier)
        ? "export default new Proxy({}, { get: (_, key) => String(key) })"
        : "export default undefined",
    );
  }
  if (
    /\.(?:apng|bmp|png|jpe?g|jfif|pjpeg|pjp|gif|svg|ico|webp|avif|cur|jxl|mp4|webm|ogg|mp3|wav|flac|aac|opus|mov|m4a|vtt|woff2?|eot|ttf|otf|webmanifest|pdf|txt)(?:\?.*)?$/i.test(
      specifier,
    )
  ) {
    return moduleUrl('export default ""');
  }
}

const environmentModule = `export const browser = false, building = false, dev = false, version = "";`;
const noopExports = (names) =>
  names
    .split(" ")
    .map((name) => `export function ${name}() {}`)
    .join("\n");
const storesModule = `
const subscribe = () => () => {};
export const page = { subscribe }, navigating = { subscribe };
export const updated = { subscribe, check: () => Promise.resolve(false) };
export function getStores() { return { page, navigating, updated }; }
`;
const workersModule = `
class Entrypoint {
  constructor(ctx, env) { Object.assign(this, { ctx, env }); }
}
export class WorkerEntrypoint extends Entrypoint {}
export class DurableObject extends Entrypoint {}
export class WorkflowEntrypoint extends Entrypoint {}
export class RpcTarget {}
export class RpcStub {}
export class RpcPromise {}
export class RpcProperty {}
export class ServiceStub {}
function stub(label) {
  return new Proxy(function () {}, {
    get(_, key) {
      if (key === 'then') return undefined;
      if (key === 'toString' || key === 'valueOf' || key === Symbol.toPrimitive) return () => label;
      if (key === Symbol.toStringTag) return 'Object';
      return stub(label + '.' + String(key));
    },
    apply: () => stub(label + '()'),
    construct: () => stub(label + '#instance'),
  });
}
${"env cache tracing withEnv withExports withEnvAndExports waitUntil abortIsolate"
  .split(" ")
  .map((name) => `export const ${name} = stub('${name}');`)
  .join("\n")}
const exportsStub = stub('exports');
export { exportsStub as exports };
`;

const reservedExports = new Set(
  (
    "do if in for let new try var case else enum eval null this true void with await break catch class const false " +
    "super throw while yield delete export import public return static switch typeof default extends finally package " +
    "private continue debugger function arguments interface protected implements instanceof"
  ).split(" "),
);

function envModule(visibility, mode) {
  const keyFilter = (key) =>
    visibility === "all" || (visibility === "public") === key.startsWith("PUBLIC_");
  if (mode === "static") {
    return Object.entries(process.env)
      .filter(
        ([key]) =>
          keyFilter(key) && /^[a-zA-Z_$][a-zA-Z0-9_$]*$/.test(key) && !reservedExports.has(key),
      )
      .map(([key, value]) => `export const ${key} = ${JSON.stringify(value)};`)
      .join("\n");
  }
  const filter =
    visibility === "all"
      ? "true"
      : `${visibility === "private" ? "!" : ""}key.startsWith('PUBLIC_')`;
  return `
const visible = (key) => typeof key === 'string' && ${filter};
${mode === "explicit" ? "export default" : "export const env ="} new Proxy({}, {
  get: (_, key) => visible(key) ? process.env[key] : undefined,
  has: (_, key) => visible(key) && key in process.env,
  ownKeys: () => Object.keys(process.env).filter(visible),
  getOwnPropertyDescriptor: (_, key) => visible(key) && key in process.env
    ? { value: process.env[key], enumerable: true, configurable: true }
    : undefined,
});`;
}

function configurationAliases() {
  const explicit = envModule("all", "explicit");
  const modules = {
    "$env/dynamic/private": envModule("private", "dynamic"),
    "$env/dynamic/public": envModule("public", "dynamic"),
    "$env/static/private": envModule("private", "static"),
    "$env/static/public": envModule("public", "static"),
    "$app/env/private": explicit,
    "$app/env/public": explicit,
    "$app/environment": environmentModule,
    "$app/env": environmentModule,
    "$app/server": `${noopExports("getRequestEvent read query prerender command form")}\nexport const requested = false;`,
    "$app/paths": `
export const base = '', assets = '';
export const resolve = (path) => path, resolveRoute = resolve, asset = resolve;
export async function match() { return null; }
`,
    "$app/navigation": noopExports(
      "goto invalidate invalidateAll preloadData preloadCode beforeNavigate afterNavigate onNavigate disableScrollHandling pushState replaceState refreshAll",
    ),
    "$app/state":
      "export const page = {}, navigating = {}, updated = { check: () => Promise.resolve(false) };",
    "$app/stores": storesModule,
    "$app/forms": noopExports("applyAction deserialize enhance"),
    "$service-worker":
      "export const base = '', build = [], files = [], prerendered = [], version = '';",
    "cloudflare:workers": workersModule,
  };
  // Jiti recognizes the alias as an importable URL when its last segment has an extension.
  return Object.fromEntries(
    Object.entries(modules).map(([name, body]) => [name, moduleUrl(`${body}\n// .unknown\n`)]),
  );
}
