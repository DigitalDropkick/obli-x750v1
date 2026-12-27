#!/usr/bin/env python3
"""Wi-Fi handshake AP scan UI regression tests."""
import pathlib
import subprocess
import unittest


ROOT = pathlib.Path(__file__).resolve().parents[1]
SOURCE = ROOT / 'files/www/luci-static/resources/ddk/console-app.js'


class WifiApScanTests(unittest.TestCase):
    def test_scan_displays_ap_from_earlier_radio_when_last_radio_is_empty(self):
        source = SOURCE.read_text()
        parse = source[source.index('\tfunction parseSurveyCells(text)'):source.index('\tasync function latestSurveyCells()')]
        latest = source[source.index('\tasync function latestSurveyCells()'):source.index('\tfunction downloadWordlist(name)')]
        menu = source[source.index('\tasync function wifiApMenu()'):source.index('\tfunction wifiHandshakePrompt()')]
        harness = r'''
const parseSource = PARSE_SOURCE;
const latestSource = LATEST_SOURCE;
const menuSource = MENU_SOURCE;
const apText = 'Cell 01 - Address: 38:94:ED:EB:59:81\n          ESSID: "LFT1"\n          Mode: Master  Channel: 4\n          Signal: -27 dBm  Quality: 70/70\n';
let modalBody;
const jobs = [];
function text(node) {
  if (node == null || node === false) return '';
  if (Array.isArray(node)) return node.map(text).join('\n');
  if (typeof node === 'string' || typeof node === 'number') return String(node);
  return (node.label || '') + '\n' + text(node.children) + '\n' + (node.textContent || '');
}
function h(tag, attrs, ...children) { return {tag, attrs: attrs || {}, children, textContent: '', appendChild(child) { this.children.push(child); }}; }
function button(label, className, handler) { return {label, className, handler, children: [], textContent: ''}; }
function replace(parent, ...children) { parent.children = children; }
function showModal(title, body) { modalBody = body; }
function jobOutput(job) { return job.stdout || ''; }
function structuredEnvelope(options) { return options.interface; }
function sleep() { return Promise.resolve(); }
function showWordlists() {}
function startContinuous() {}
function downloadOperatorArtifact() {}
const TERMINAL_JOB = ['complete', 'failed', 'stopped', 'timed_out', 'aborted'];
async function exec(args) {
  if (args.join(' ') === 'action describe wireless.survey') return {fields: [{name: 'interface', options: [{value: 'wlan0'}, {value: 'wlan1'}]}]};
  if (args[0] === 'action' && args[1] === 'prepare') return {prepared_id: 'prep-' + args[3]};
  if (args[0] === 'job' && args[1] === 'start') {
    const id = 'job-' + args[2].slice(5);
    jobs.push({id, status: 'complete', metadata: {action_id: 'wireless.survey', created_at: jobs.length + 1}});
    return {id};
  }
  if (args[0] === 'job' && args[1] === 'status') return {id: args[2], status: 'complete', stdout: args[2] === 'job-wlan0' ? apText : ''};
  if (args[0] === 'job' && args[1] === 'list') return jobs;
  if (args[0] === 'oui') return jobs.map(() => ({}));
  throw new Error('Unexpected exec: ' + JSON.stringify(args));
}
eval(parseSource + '\n' + latestSource + '\n' + menuSource);
function findButton(node, label) {
  if (!node || typeof node !== 'object') return null;
  if (node.label === label) return node;
  for (const child of node.children || []) { const found = findButton(child, label); if (found) return found; }
  return null;
}
(async () => {
  await wifiApMenu();
  for (let i = 0; i < 20 && !findButton(modalBody, 'Scan for access points'); i++) await new Promise(resolve => setTimeout(resolve, 0));
  const scan = findButton(modalBody, 'Scan for access points');
  if (!scan) throw new Error('Scan button did not render: ' + text(modalBody));
  await scan.handler();
  const rendered = text(modalBody);
  if (!rendered.includes('LFT1') || !rendered.includes('1 access points from the last survey')) {
    throw new Error('Earlier radio result was hidden: ' + rendered);
  }
  if (jobs.length !== 2) throw new Error('Expected both radio scans, got ' + jobs.length);
  console.log('DDK_WIFI_AP_SCAN_OK');
})().catch(error => { console.error(error.stack); process.exitCode = 1; });
'''
        harness = harness.replace('PARSE_SOURCE', repr(parse)).replace('LATEST_SOURCE', repr(latest)).replace('MENU_SOURCE', repr(menu))
        result = subprocess.run(['node', '-'], input=harness, text=True, capture_output=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('DDK_WIFI_AP_SCAN_OK', result.stdout)


if __name__ == '__main__':
    unittest.main()
