#!/usr/bin/env node
'use strict';

const { runCli } = require('../dist-cli/cli/index.js');

process.exitCode = runCli(process.argv.slice(2));
