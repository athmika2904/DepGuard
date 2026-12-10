// Run from project root: node tests/test_phase4.cjs (after npm install in frontend).
// Uses the installed TypeScript compiler to execute the pure TypeScript module.
const assert=require('node:assert/strict');
const fs=require('node:fs');
const path=require('node:path');
const Module=require('node:module');
const filename=path.resolve(__dirname,'../frontend/src/research/phase4.ts');
const ts=Module.createRequire(filename)('typescript');
const mod=new Module(filename,module);mod.filename=filename;mod.paths=Module._nodeModulePaths(path.dirname(filename));
mod._compile(ts.transpileModule(fs.readFileSync(filename,'utf8'),{compilerOptions:{module:ts.ModuleKind.CommonJS,target:ts.ScriptTarget.ES2020}}).outputText,filename);
const {sourceUsage,candidates,evaluate,keyOf}=mod.exports;
(async()=>{
 const source=new File([`// import 'fake'\nimport x from 'axios';\nimport y from '@scope/pkg/sub';\nconst q=require('lodash');\nimport('express');\nimport type {T} from 'types-only';`],'app.ts');
 const usage=await sourceUsage([source]);assert.equal(usage.parsed,1);assert.deepEqual(Object.keys(usage.evidence).sort(),['@scope/pkg','axios','express','lodash']);assert.equal(usage.evidence.axios[0].line,2);
 const v={package_name:'axios',installed_version:'1.0.0',direct:true,fixed_versions:['1.2.0','2.0.0']};
 const c=candidates(v,{dependencies:{axios:'^1.0.0'}});assert.equal(c[0].status,'Within declared ranges');assert.equal(c[1].status,'Outside declared range');assert.equal(candidates({...v,direct:false},{dependencies:{axios:'^1.0.0'}})[0].status,'Transitive: parent constraints unknown');
 const rows=[{node:'a',id:'1',package:'a',version:'1',cvss:9,original:60,score:36,epss:0,factors:{cvss:90,epss:0,context:0,kev:0}},{node:'b',id:'2',package:'b',version:'1',cvss:7,original:80,score:88,epss:1,factors:{cvss:70,epss:100,context:100,kev:100}}];
 const e=evaluate(rows,1,null);assert.equal(e.results.length,7);assert.equal(e.results[0].topOverlap,0);assert.equal(e.results[2].topOverlap,1);assert.equal(e.results[0].precision,null);assert.equal(evaluate(rows,1,{[keyOf(rows[0])]:false,[keyOf(rows[1])]:true}).results[2].precision,1);
 console.log('PASS: source evidence, semantic version constraints, ranking comparison, ablation and independent labels');
})().catch(e=>{console.error(e);process.exitCode=1;});
