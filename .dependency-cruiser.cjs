/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'no-circular',
      severity: 'error',
      comment:
        'Disallow circular dependencies across all modules in src/.',
      from: {},
      to: {
        circular: true,
      },
    },
    {
      name: 'engine-pure-no-ui-or-workers',
      severity: 'error',
      comment:
        'src/engine/ must remain pure TypeScript and never import React, Next.js, GSAP, UI modules, or Web Workers.',
      from: {
        path: '^src/engine/',
      },
      to: {
        path: '^(?:node_modules/(?:react|react-dom|next|gsap|@gsap)|src/(?:components|app|workers))',
      },
    },
    {
      name: 'engine-prod-no-node-builtins',
      severity: 'error',
      comment:
        'Production files in src/engine/ must run inside browser Web Workers without Node.js built-in modules.',
      from: {
        path: '^src/engine/(?!__tests__/)',
      },
      to: {
        dependencyTypes: ['core'],
      },
    },
    {
      name: 'workers-no-ui',
      severity: 'error',
      comment:
        'src/workers/ may import src/engine/ and src/presets/, never src/components/ or src/app/.',
      from: {
        path: '^src/workers/',
      },
      to: {
        path: '^src/(?:components|app)/',
      },
    },
    {
      name: 'ui-no-direct-engine',
      severity: 'error',
      comment:
        'src/app/ and src/components/ must not import src/engine/ directly; route analysis through src/workers/client.ts or src/presets/.',
      from: {
        path: '^src/(?:app|components)/',
      },
      to: {
        path: '^src/engine/',
      },
    },
    {
      name: 'cli-pure-engine-only',
      severity: 'error',
      comment:
        'src/cli/ may only import src/engine/ and Node built-ins, never React, Next.js, GSAP, UI modules, or Web Workers.',
      from: {
        path: '^src/cli/',
      },
      to: {
        path: '^(?:node_modules/(?:react|react-dom|next|gsap|@gsap)|src/(?:components|app|workers))',
      },
    },
  ],
  options: {
    doNotFollow: {
      path: 'node_modules',
    },
    tsPreCompilationDeps: true,
    tsConfig: {
      fileName: 'tsconfig.json',
    },
    enhancedResolveOptions: {
      exportsFields: ['exports'],
      conditionNames: ['import', 'require', 'node', 'default'],
      mainFields: ['module', 'main', 'types', 'typings'],
    },
    reporterOptions: {
      text: {
        highlightFocused: true,
      },
    },
  },
};
