import { mkdir, cp, copyFile, rm } from 'node:fs/promises';
await rm('dist', {recursive:true,force:true});
await mkdir('dist/vendor',{recursive:true});
for (const file of ['index.html','style.css','script.js','private.html','private.css','private.js']) await copyFile(file,'dist/'+file);
await cp('assets','dist/assets',{recursive:true});
await copyFile('node_modules/@simplewebauthn/browser/dist/bundle/index.umd.min.js','dist/vendor/simplewebauthn.min.js');
