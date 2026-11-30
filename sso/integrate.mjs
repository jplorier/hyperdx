#!/usr/bin/env node
// Deterministically integrate the SSO overlay into a HyperDX source tree.
//
//   node sso/integrate.mjs <target-dir>
//
// Four steps, all idempotent:
//   1. Copy every file under sso/overlay/ into <target-dir> (new files only,
//      mirroring repo paths) — these never conflict with upstream.
//   2. Anchor-based codemod of packages/api/src/middleware/auth.ts to route
//      unauthenticated requests through the proxy-auth middleware. Fails loudly
//      if the expected anchors are missing (i.e. upstream changed that file's
//      shape) instead of silently producing a broken build.
//   3. Anchor-based codemod of packages/api/src/api-app.ts mounting the
//      app-wide role guard (viewer/member/admin, from proxy-supplied groups).
//   4. Anchor-based codemod of packages/app/src/HDXMultiSeriesTimeChart.tsx
//      so time-chart x-axis ticks show the date on ranges longer than a day.
//   5. Anchor-based codemod of packages/api/src/mcp/utils/registerTool.ts
//      gating each MCP write tool by role (MCP multiplexes tools over one POST).
import { cp, readFile, writeFile, stat } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import path from 'node:path';

const here = path.dirname(fileURLToPath(import.meta.url));
const overlayDir = path.join(here, 'overlay');
const target = path.resolve(process.argv[2] || '.');

async function exists(p) {
  try {
    await stat(p);
    return true;
  } catch {
    return false;
  }
}

// 1) Overlay new files.
await cp(overlayDir, target, { recursive: true });
console.log(`[sso] copied overlay -> ${target}`);

// 2) Codemod the single auth chokepoint.
const authPath = path.join(target, 'packages/api/src/middleware/auth.ts');
if (!(await exists(authPath))) {
  throw new Error(`[sso] expected file not found: ${authPath}`);
}

let src = await readFile(authPath, 'utf8');

if (src.includes('./proxyAuth')) {
  console.log('[sso] auth.ts already integrated, skipping codemod');
} else {
  const importAnchor = "import logger from '@/utils/logger';";
  if (!src.includes(importAnchor)) {
    throw new Error('[sso] import anchor not found in auth.ts');
  }
  src = src.replace(
    importAnchor,
    `${importAnchor}\nimport { proxyAuthEnabled, proxyAuthenticate } from './proxyAuth';`,
  );

  // The bare `res.sendStatus(401)` (no `return`) terminating isUserAuthenticated,
  // immediately followed by getNonNullUserWithTeam — unique in this file.
  const branchAnchor =
    '  res.sendStatus(401);\n}\n\nexport function getNonNullUserWithTeam';
  if (!src.includes(branchAnchor)) {
    throw new Error(
      '[sso] branch anchor not found in auth.ts (isUserAuthenticated layout changed)',
    );
  }
  src = src.replace(
    branchAnchor,
    '  if (proxyAuthEnabled()) {\n    return proxyAuthenticate(req, res, next);\n  }\n\n' +
      branchAnchor,
  );

  await writeFile(authPath, src);
  console.log('[sso] patched isUserAuthenticated in auth.ts');
}

// 3) Mount the role guard app-wide, before every router (incl. /mcp, /api/v2).
const appPath = path.join(target, 'packages/api/src/api-app.ts');
if (!(await exists(appPath))) {
  throw new Error(`[sso] expected file not found: ${appPath}`);
}

let appSrc = await readFile(appPath, 'utf8');

if (appSrc.includes('proxyAuthRoleGuard')) {
  console.log('[sso] api-app.ts already integrated, skipping codemod');
} else {
  const appImportAnchor =
    "import { appErrorHandler } from './middleware/error';";
  const corsAnchor = 'app.use(defaultCors);';
  if (!appSrc.includes(appImportAnchor) || !appSrc.includes(corsAnchor)) {
    throw new Error('[sso] anchors not found in api-app.ts (layout changed)');
  }
  appSrc = appSrc
    .replace(
      appImportAnchor,
      `${appImportAnchor}\nimport { proxyAuthRoleGuard } from './middleware/proxyAuthRoles';`,
    )
    .replace(corsAnchor, `${corsAnchor}\napp.use(proxyAuthRoleGuard);`);

  await writeFile(appPath, appSrc);
  console.log('[sso] mounted proxyAuthRoleGuard in api-app.ts');
}

// 4) Time-chart x-axis: upstream formats every tick after the first as
//    time-of-day only ('time'), whatever the range. Over a 30-day range that is
//    a row of identical "9:00:00 AM" labels with no dates. When the range spans
//    more than a day, label every tick with its date ('short' = MMM d h:mma).
const chartPath = path.join(
  target,
  'packages/app/src/HDXMultiSeriesTimeChart.tsx',
);
if (!(await exists(chartPath))) {
  throw new Error(`[sso] expected file not found: ${chartPath}`);
}

let chartSrc = await readFile(chartPath, 'utf8');

if (chartSrc.includes('xTickSpansDays')) {
  console.log(
    '[sso] HDXMultiSeriesTimeChart.tsx already integrated, skipping codemod',
  );
} else {
  const tickAnchor =
    '  const xTickFormatter = useCallback(\n' +
    '    (value: number, index: number) => {\n' +
    '      return formatTime(value * 1000, {\n' +
    "        format: index === 0 ? 'normal' : 'time',\n" +
    '      });\n' +
    '    },\n' +
    '    [formatTime],\n' +
    '  );';
  if (chartSrc.split(tickAnchor).length !== 2) {
    throw new Error(
      '[sso] xTickFormatter anchor not found exactly once in HDXMultiSeriesTimeChart.tsx (layout changed)',
    );
  }
  chartSrc = chartSrc.replace(
    tickAnchor,
    '  const xTickSpansDays =\n' +
      '    dateRange[1].getTime() - dateRange[0].getTime() > 24 * 60 * 60 * 1000;\n' +
      '  const xTickFormatter = useCallback(\n' +
      '    (value: number, index: number) => {\n' +
      '      return formatTime(value * 1000, {\n' +
      "        format: index === 0 ? 'normal' : xTickSpansDays ? 'short' : 'time',\n" +
      '      });\n' +
      '    },\n' +
      '    [formatTime, xTickSpansDays],\n' +
      '  );',
  );

  await writeFile(chartPath, chartSrc);
  console.log(
    '[sso] patched x-axis tick format in HDXMultiSeriesTimeChart.tsx',
  );
}

// 5) Gate MCP write tools by role.
const toolPath = path.join(
  target,
  'packages/api/src/mcp/utils/registerTool.ts',
);
if (!(await exists(toolPath))) {
  throw new Error(`[sso] expected file not found: ${toolPath}`);
}

let toolSrc = await readFile(toolPath, 'utf8');

if (toolSrc.includes('guardMcpTool')) {
  console.log('[sso] registerTool.ts already integrated, skipping codemod');
} else {
  const toolImportAnchor = "import { withToolTracing } from './tracing';";
  // Wrap the callback passed to server.registerTool, whatever the arguments
  // around it look like (2.47 inlined an annotations-mirroring config object).
  const registerCall =
    /(server\.registerTool<AnyZodObject, AnyZodObject>\([\s\S]*?)\btraced(,?\s*\);)/;
  if (
    !toolSrc.includes(toolImportAnchor) ||
    !registerCall.test(toolSrc)
  ) {
    throw new Error(
      '[sso] anchors not found in registerTool.ts (layout changed)',
    );
  }
  toolSrc = toolSrc
    .replace(
      toolImportAnchor,
      `import { guardMcpTool } from '@/middleware/proxyAuthRoles';\n\n${toolImportAnchor}`,
    )
    .replace(
      registerCall,
      '$1guardMcpTool(name, config.annotations, traced)$2',
    );

  await writeFile(toolPath, toolSrc);
  console.log('[sso] gated MCP tools in registerTool.ts');
}

console.log('[sso] integration complete');
