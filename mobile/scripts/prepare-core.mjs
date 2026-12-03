import {mkdirSync,copyFileSync} from 'node:fs';
const root=new URL('../generated/',import.meta.url);
mkdirSync(root,{recursive:true});
copyFileSync(new URL('../../src/threat-review.mjs',import.meta.url),new URL('threat-review.mjs',root));
