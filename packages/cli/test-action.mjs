// Exercise the exact packaged entrypoint with GitHub file commands in an unrelated checkout.
import { execFileSync, spawnSync } from 'node:child_process';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
const action = path.resolve(process.argv[2] || 'action-build/review.mjs');
const cwd = fs.mkdtempSync(path.join(os.tmpdir(),'crxo-action-'));
const git = (...args) => execFileSync('git',args,{cwd,encoding:'utf8'}).trim();
const write = (name,value) => fs.writeFileSync(path.join(cwd,name),value);
const read = name => fs.readFileSync(path.join(cwd,name),'utf8');
function run(event,payload,inputs={},exit=0) {
  write('event',JSON.stringify(payload)); write('outputs',''); write('summary','');
  const p = spawnSync(process.execPath,[action],{cwd,encoding:'utf8',env:{
    PATH:process.env.PATH, HOME:cwd, GITHUB_EVENT_NAME:event,GITHUB_EVENT_PATH:path.join(cwd,'event'),
    GITHUB_OUTPUT:path.join(cwd,'outputs'),GITHUB_STEP_SUMMARY:path.join(cwd,'summary'),...inputs,
  }});
  assert.equal(p.status,exit,p.stdout+p.stderr);
  if (exit===2) assert.equal(read('outputs'),'');
  return read('outputs');
}
try {
  git('init','-q');
  const commit=()=>{git('add','package.json');git('-c','user.email=test@example.invalid','-c','user.name=test','commit','-qm','test');return git('rev-parse','HEAD')};
  write('package.json',JSON.stringify({dependencies:{openai:'6.0.0'}}));
  const a=commit();
  write('package.json',JSON.stringify({dependencies:{openai:'6.0.0','@anthropic-ai/sdk':'0.60.0'}}));
  const b=commit();
  const pr={pull_request:{base:{sha:a}}};
  assert.match(run('pull_request',pr,{INPUT_EXPECTED:b}),/changes=[1-9]/);
  assert.match(read('summary'),/provider/);
  console.log(read('summary'));
  run('push',{before:a},{INPUT_GATE:'changes'},1);
  assert.match(run('push',{before:'0'.repeat(40)}),/changes=unknown/);
  assert.match(run('workflow_dispatch',{}, {INPUT_BASE:b}),/changes=0/);
  run('push',{before:'a'.repeat(40)},{},2);
  run('pull_request',pr,{INPUT_EXPECTED:a},2);
  run('pull_request',pr,{INPUT_GATE:'typo'},2);
  assert.equal(fs.existsSync(path.join(cwd,'.crxo')),false);
  console.log('Packaged Action smoke checks passed');
} finally { fs.rmSync(cwd,{recursive:true,force:true}); }
