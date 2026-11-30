'use strict';

// Inline interpreter code that builds a guarded word from literal pieces is read as the joined word.
// Every case is a string handed to evaluate(): nothing here runs an interpreter or reads a credential.

const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');

const G = require(path.resolve(__dirname, '..', 'tools', 'mac-yolo-credential-guard.js'));
const base = fs.mkdtempSync(path.join(os.tmpdir(), 'mycg-pieces-'));
const home = path.join(base, 'home');
fs.mkdirSync(home, { recursive: true });
const ctx = { home, env: {}, tmpRoots: [], pathDirs: [], appDirs: [], logDir: path.join(home, 'logs'), nodePath: process.execPath, ppid: 500, run: () => ({ status: 1, stdout: '', stderr: '' }), now: () => new Date('2026-11-30T15:00:00Z') };
const ev = (command) => G.evaluate({ tool_name: 'Bash', tool_input: { command } }, ctx);

try {
  const S = (...p) => p.join('');
  const denied = [
    'python3 -c "import subprocess;subprocess.run([\\"sec\\"+\\"urity\\",\\"find-generic-password\\"])"',
    "python3 -c \"import os;os.system('sec'+'urity dump-keychain')\"",
    "python3 -c \"import os;os.system(chr(115)+'ecurity dump-keychain')\"",
    "python3 -c \"import os;os.system('\\x73ecurity dump-keychain')\"",
    "python3 -c \"import os;os.system(''.join(['sec','urity'])+' dump-keychain')\"",
    "node -e \"require('child_process').execSync(['sec','urity'].join('')+' dump-keychain')\"",
    `node -e "require('child_process').execSync(String.fromCharCode(115,101,99)+'urity ${S('dump-', 'keychain')}')"`,
  ];
  for (const c of denied) {
    const v = ev(c);
    assert.strictEqual(v.deny, true, `expected deny for ${c}`);
    assert.strictEqual(v.rule, 'keychain', `expected keychain for ${c}, got ${v.rule}`);
  }
  const allowed = [
    'python3 -c "print(1+1)"',
    "python3 -c \"print('sec'+'urity is a word')\"",
    "node -e \"console.log(['a','b'].join(''))\"",
    'grep -r "security find-generic-password" docs/',
  ];
  for (const c of allowed) assert.strictEqual(ev(c).deny, false, `expected allow for ${c}`);
  console.log(`ok - ${denied.length} joined-piece commands denied, ${allowed.length} harmless ones allowed`);
} finally {
  fs.rmSync(base, { recursive: true, force: true });
}
