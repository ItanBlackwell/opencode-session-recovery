// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import {readFileSync,writeFileSync,mkdirSync} from 'node:fs';
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8');
const write=(name,value)=>writeFileSync(new URL(name,import.meta.url),value);
mkdirSync(new URL('./dist/',import.meta.url),{recursive:true});
const core=read('./src/core.mjs').replace(/^export /gm,'');
const pkg=JSON.parse(read('./package.json'));
const meta=JSON.stringify({version:pkg.version,copyright:pkg.copyright});
write('./dist/server.mjs',core+'\n'+read('./src/server.mjs').replace(/^import .*from '\.\/core\.mjs';\n/m,''));
write('./dist/gui-experimental.cjs',[core,read('./src/i18n.cjs'),read('./src/updater.cjs'),read('./src/gui-body.cjs').replace('__METADATA__',()=>meta)].join('\n'));
