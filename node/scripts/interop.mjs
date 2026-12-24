// Tests the built add-on against Go peers. With `bench` it measures the add-on
// instead, which must then be a release build.
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';

const tests = [
  'TestNodeEndpoints/Node', 'TestNodeEndpoints/Bun',
  'TestNodeStreams/Node', 'TestNodeStreams/Bun',
  'TestNodeInterop/NodeToGo', 'TestNodeInterop/GoToNode',
  'TestNodeInterop/BunToGo', 'TestNodeInterop/GoToBun',
  'TestNodeUnconfirmedReply/Node', 'TestNodeUnconfirmedReply/Bun',
];
const benchmarks = ['BenchmarkNodeRelay/NodeToGo', 'BenchmarkNodeRelay/BunToGo'];
const metrics = ['transfer-ms', 'idle-ms', 'idle-cpu-ms', 'rss-KiB', 'close-ms', 'derp-KiB'];

const [mode, ...extra] = process.argv.slice(2);
if (extra.length || (mode !== undefined && mode !== 'bench')) throw new Error('usage: interop.mjs [bench]');
const bench = mode === 'bench';

const selection = bench
  ? ['-run', '^$', '-bench', '^BenchmarkNodeRelay$', '-benchtime', '1x']
  : ['-v', '-run', '^TestNode'];
const go = spawn('go', ['test', '-tags', 'node', '-count=1', '-timeout', '5m', ...selection, '.'], {
  cwd: fileURLToPath(new URL('../../interop/go', import.meta.url)),
  stdio: ['ignore', 'pipe', 'inherit'],
});
let output = '';
go.stdout.setEncoding('utf8').on('data', (text) => {
  process.stdout.write(text);
  output += text;
});
const [status] = await once(go, 'close');

// Go also succeeds when a filter or build tag matches nothing, so require each result.
const lines = output.split('\n');
const passed = (name) => lines.some((line) => line.trimStart().startsWith(`--- PASS: ${name} (`));
const measured = (name) => lines.some((line) => {
  // Go appends the processor count to the name, and separates the results with tabs.
  const [label, runs, ...results] = line.split('\t').map((field) => field.trim());
  return label.replace(/-\d+$/, '') === name && runs === '1' &&
    metrics.every((metric) => results.some((result) => /^\d+(\.\d+)? (.+)$/.exec(result)?.[2] === metric));
});
const missing = bench ? benchmarks.filter((name) => !measured(name)) : tests.filter((name) => !passed(name));
for (const name of missing) console.error(`no result for ${name}`);
if (status !== 0 || missing.length) process.exitCode = 1;
