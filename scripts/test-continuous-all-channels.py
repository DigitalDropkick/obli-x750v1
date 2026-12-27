#!/usr/bin/env python3
"""All-band/all-channel continuous collector contract with synthetic radios."""
import json
import os
import pathlib
import signal
import subprocess
import tempfile
import time
import unittest


class ContinuousAllChannelTests(unittest.TestCase):
    def test_per_radio_manifest_has_hard_size_bound(self):
        source = (pathlib.Path(__file__).resolve().parents[1] / 'files/usr/libexec/ddk-continuous-collect').read_text()
        self.assertIn('tail -c 1048576', source)

    def test_all_radio_artifacts_have_authenticated_read_access(self):
        source = (pathlib.Path(__file__).resolve().parents[1] / 'files/usr/share/rpcd/acl.d/ddk-field-console.json').read_text()
        self.assertIn('/overlay/ddk-field-console/artifacts/job-[0-9]*-[0-9]*/phy[0-9]*-f[0-9]*-ch[0-9]*-r[0-9]*.pcap', source)
        self.assertIn('/overlay/ddk-field-console/artifacts/job-[0-9]*-[0-9]*/continuous-phy[0-9]*.txt', source)

    def test_ui_starts_one_all_radio_job_without_first_phy_gate(self):
        source = (pathlib.Path(__file__).resolve().parents[1] / 'files/www/luci-static/resources/ddk/console-app.js').read_text()
        section = source[source.index('async function startContinuous()'):source.index('async function wifiApMenu()')]
        self.assertIn("startAction('wireless.continuous', { dwell: 20 }", section)
        self.assertNotIn('phyPromise', section)
        self.assertNotIn("'No radio available'", section)

    def test_all_channels_empty_aps_concurrent_radios_and_restoration(self):
        with tempfile.TemporaryDirectory(prefix='ddk-continuous-all-') as temporary:
            root = pathlib.Path(temporary)
            state = root / 'state'
            state.mkdir()
            binaries = root / 'bin'
            binaries.mkdir()
            sysroot = root / 'sys'
            for phy in ('phy0', 'phy1'):
                (sysroot / phy).mkdir(parents=True)
            source = (pathlib.Path(__file__).resolve().parents[1] / 'files/usr/libexec/ddk-continuous-collect').read_text()
            source = source.replace('/sys/class/ieee80211', str(sysroot))
            helper = root / 'ddk-continuous-collect'
            helper.write_text(source)
            common = '''import json, os, pathlib, sys, time
state = pathlib.Path(os.environ['FAKE_STATE'])
def event(kind, **values):
    with (state / 'events.jsonl').open('a') as handle:
        handle.write(json.dumps({'kind': kind, 'time': time.monotonic(), **values}) + '\\n')
def phy_for(mon):
    path = state / ('mon-' + mon)
    return path.read_text() if path.exists() else ''
'''
            (binaries / 'iw').write_text('#!/usr/bin/python3\n' + common + '''
args = sys.argv[1:]
if len(args) >= 3 and args[0] == 'phy' and args[2] == 'info':
    phy = args[1]
    print('* 2412 MHz [1] (20.0 dBm)' if phy == 'phy0' else '* 5180 MHz [36] (20.0 dBm)')
    print('* 2437 MHz [6] (20.0 dBm)' if phy == 'phy0' else '* 5200 MHz [40] (20.0 dBm)')
    print('* 2484 MHz [14] (disabled)' if phy == 'phy0' else '* 5240 MHz [48] (disabled)')
elif len(args) >= 5 and args[0] == 'phy':
    (state / ('mon-' + args[4])).write_text(args[1])
    event('monitor_add', phy=args[1], mon=args[4])
elif len(args) >= 4 and args[0] == 'dev' and args[2] == 'set':
    event('set_channel', phy=phy_for(args[1]), channel=int(args[3]))
elif len(args) >= 3 and args[0] == 'dev' and args[2] == 'del':
    event('monitor_del', phy=phy_for(args[1]))
elif len(args) >= 3 and args[0] == 'dev' and args[2] == 'scan':
    event('unexpected_ap_scan', phy=phy_for(args[1]))
''')
            (binaries / 'tcpdump').write_text('#!/usr/bin/python3\n' + common + '''
args = sys.argv[1:]
mon = args[args.index('-i') + 1]
output = args[args.index('-w') + 1]
dwell = args[args.index('-G') + 1]
event('capture_start', phy=phy_for(mon), file=pathlib.Path(output).name, dwell=dwell)
time.sleep(0.15)
pathlib.Path(output).write_bytes(b'PCAP' + pathlib.Path(output).name.encode())
event('capture_end', phy=phy_for(mon), file=pathlib.Path(output).name)
''')
            (binaries / 'sleep').write_text('#!/usr/bin/python3\nimport sys,time\ntime.sleep(min(float(sys.argv[1]),0.02))\n')
            (binaries / 'ubus').write_text('#!/usr/bin/python3\n' + common + "event('ubus', args=sys.argv[1:])\n")
            (binaries / 'ip').write_text('#!/usr/bin/python3\n' + common + "event('ip', args=sys.argv[1:])\n")
            (binaries / 'uci').write_text('#!/usr/bin/python3\n' + common + '''
args = sys.argv[1:]
if 'wireless.radio0.path' in args: print('platform/radio0')
elif 'wireless.radio1.path' in args: print('pci/radio1')
''')
            (binaries / 'readlink').write_text('#!/usr/bin/python3\n' + common + '''
args = sys.argv[1:]
if 'phy0' in args[-1]: print('/devices/platform/radio0')
elif 'phy1' in args[-1]: print('/devices/pci/radio1')
''')
            for command in binaries.iterdir():
                command.chmod(0o755)
            environment = os.environ.copy()
            environment['PATH'] = str(binaries) + ':/usr/bin:/bin'
            environment['FAKE_STATE'] = str(state)
            manifest = root / 'out/continuous.txt'
            process = subprocess.Popen(['/bin/sh', str(helper), 'all', '5', str(manifest)], env=environment, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
            deadline = time.monotonic() + 8
            events = []
            try:
                while time.monotonic() < deadline:
                    event_path = state / 'events.jsonl'
                    events = [json.loads(line) for line in event_path.read_text().splitlines()] if event_path.exists() else []
                    first_round_ends = [item for item in events if item['kind'] == 'capture_end' and '-r1.pcap' in item['file']]
                    if len(first_round_ends) >= 4:
                        break
                    if process.poll() is not None:
                        break
                    time.sleep(0.03)
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGTERM)
                stdout, stderr = process.communicate(timeout=5)
            event_path = state / 'events.jsonl'
            events = [json.loads(line) for line in event_path.read_text().splitlines()] if event_path.exists() else []
            self.assertEqual(len([item for item in events if item['kind'] == 'capture_end' and '-r1.pcap' in item['file']]), 4, stdout + stderr + json.dumps(events))
            expected = {
                'phy0-f2412-ch1-r1.pcap', 'phy0-f2437-ch6-r1.pcap',
                'phy1-f5180-ch36-r1.pcap', 'phy1-f5200-ch40-r1.pcap',
            }
            first_starts = {item['file']: item for item in events if item['kind'] == 'capture_start' and '-r1.pcap' in item['file']}
            first_ends = {item['file']: item for item in events if item['kind'] == 'capture_end' and '-r1.pcap' in item['file']}
            self.assertEqual(set(first_starts), expected)
            self.assertEqual(set(first_ends), expected)
            self.assertFalse([item for item in events if item['kind'] == 'unexpected_ap_scan'])
            self.assertTrue(all(item['dwell'] == '5' for item in first_starts.values()))
            for first, second in (('phy0-f2412-ch1-r1.pcap', 'phy0-f2437-ch6-r1.pcap'), ('phy1-f5180-ch36-r1.pcap', 'phy1-f5200-ch40-r1.pcap')):
                self.assertLessEqual(first_ends[first]['time'], first_starts[second]['time'])
            self.assertLess(first_starts['phy0-f2412-ch1-r1.pcap']['time'], first_ends['phy1-f5180-ch36-r1.pcap']['time'])
            self.assertLess(first_starts['phy1-f5180-ch36-r1.pcap']['time'], first_ends['phy0-f2412-ch1-r1.pcap']['time'])
            for name in expected:
                self.assertTrue((manifest.parent / name).is_file())
            self.assertTrue((manifest.parent / 'continuous-phy0.txt').is_file())
            self.assertTrue((manifest.parent / 'continuous-phy1.txt').is_file())
            radio_calls = [item for item in events if item['kind'] == 'ubus']
            self.assertEqual(len([item for item in radio_calls if 'down' in item['args']]), 2)
            self.assertEqual(len([item for item in radio_calls if 'up' in item['args']]), 2, stdout + stderr + json.dumps(events))
            self.assertEqual(len([item for item in events if item['kind'] == 'monitor_del']), 2, json.dumps(events))


if __name__ == '__main__':
    unittest.main()
