#!/usr/bin/env python3
"""Synthetic terminal-job fixtures for the durable field-evidence/v1 sealer."""
import hashlib
import json
import os
import pathlib
import shutil
import signal
import struct
import subprocess
import tempfile
import time
import unittest


class FieldEvidenceReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='ddk-field-evidence-')
        self.root = pathlib.Path(self.temporary.name)
        source = (pathlib.Path(__file__).resolve().parents[1] / 'files/usr/libexec/ddk-input-sealer').read_text()
        source = source.replace('/tmp/ddk/jobs', str(self.root / 'state/jobs'))
        source = source.replace('/overlay/ddk-field-console', str(self.root / 'persist'))
        source = source.replace('/usr/share/ddk-field-console/VERSION', str(self.root / 'VERSION'))
        self.worker = self.root / 'ddk-input-sealer'
        self.worker.write_text(source)
        (self.root / 'VERSION').write_text('4.2.1\n')
        self.jobs = self.root / 'state/jobs'
        self.artifacts = self.root / 'persist/artifacts'
        self.outbox = self.root / 'persist/field-evidence/v1'

    def tearDown(self):
        self.temporary.cleanup()

    def fixture(self, job_id='job-1789330000-123', action='network.fping', status='complete', metadata=None):
        directory = self.jobs / job_id
        directory.mkdir(parents=True)
        record = {'id': job_id, 'action_id': action, 'created_at': 1789330000}
        record.update(metadata or {})
        (directory / 'metadata.json').write_text(json.dumps(record))
        (directory / 'status').write_text(status + '\n')
        (directory / 'stdout').write_text('public collector output\n')
        (directory / 'stderr').write_text('')
        return directory

    def seal(self, job_id='job-1789330000-123', ok=True):
        result = subprocess.run(['python3', str(self.worker), 'receipt', job_id], capture_output=True, text=True, timeout=45)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
        return result

    def segment(self, name, job_id='job-1789330000-123', ok=True):
        result = subprocess.run(['python3', str(self.worker), 'segment', job_id, name], capture_output=True, text=True, timeout=45)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
        return result

    def ack(self, envelope_id, ok=True):
        result = subprocess.run(['python3', str(self.worker), 'ack', envelope_id], capture_output=True, text=True, timeout=45)
        if ok:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0)
        return result

    def receipts(self):
        return list(self.outbox.glob('*/receipt.json'))

    def receipt(self):
        receipts = self.receipts()
        self.assertEqual(len(receipts), 1)
        return json.loads(receipts[0].read_text())

    def test_ack_deletes_only_exact_envelope_and_is_idempotent(self):
        first = self.outbox / ('a' * 64)
        second = self.outbox / ('b' * 64)
        (first / 'artifacts').mkdir(parents=True)
        second.mkdir(parents=True)
        (first / 'receipt.json').write_text('{}')
        (first / 'artifacts/segment.pcap').write_bytes(b'attached evidence')
        (second / 'receipt.json').write_text('{}')
        self.ack('a' * 64)
        self.assertFalse(first.exists())
        self.assertTrue((second / 'receipt.json').is_file())
        self.ack('a' * 64)
        self.assertTrue((second / 'receipt.json').is_file())
        for malformed in ('abc', 'c' * 63, 'g' * 64, '../' + 'c' * 64, '/tmp/' + 'c' * 64):
            self.ack(malformed, ok=False)
            self.assertTrue((second / 'receipt.json').is_file())

    def test_wireless_monitor_streams_packet_safe_segments_before_stop(self):
        self.fixture(action='wireless.monitor', status='running')
        source = self.artifacts / 'job-1789330000-123' / 'wireless.pcap'
        source.parent.mkdir(parents=True)
        header = struct.pack('<IHHIIII', 0xA1B2C3D4, 2, 4, 0, 0, 65535, 127)
        packets = [bytes([index + 1]) * 60 for index in range(4)]
        records = [struct.pack('<IIII', 100 + index, 0, len(packet), len(packet)) + packet
                   for index, packet in enumerate(packets)]
        source.write_bytes(header + b''.join(records))
        limited_worker = self.root / 'ddk-input-sealer-small-segments'
        limited_worker.write_text(self.worker.read_text().replace(
            'RECEIPT_ATTACHMENT_LIMIT = 64 * 1024 * 1024',
            'RECEIPT_ATTACHMENT_LIMIT = 128'))
        process = subprocess.Popen(
            ['python3', str(limited_worker), 'monitor', 'job-1789330000-123'],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        try:
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline and not self.receipts():
                if process.poll() is not None:
                    break
                time.sleep(0.05)
            running_receipts = [json.loads(path.read_text()) for path in self.receipts()]
            self.assertTrue(running_receipts, process.stderr.read() if process.poll() is not None else 'no live segment')
            self.assertIsNone(process.poll(), 'monitor segmenter exited before the capture stopped')
            self.assertTrue(all(item['artifacts'][0]['availability'] == 'attached'
                                for item in running_receipts))
        finally:
            if process.poll() is None:
                process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=15)
        self.assertEqual(process.returncode, 0, stderr)
        segments = sorted((json.loads(path.read_text()) for path in self.receipts()),
                          key=lambda item: item['segment']['index'])
        self.assertGreaterEqual(len(segments), 2)
        streamed = []
        for item in segments:
            self.assertEqual(item['job']['id'], 'job-1789330000-123')
            self.assertEqual(item['job']['state'], 'running')
            self.assertEqual(item['artifacts'][0]['availability'], 'attached')
            payload = (self.outbox / item['envelope_id'] / 'artifacts' /
                       item['segment']['name']).read_bytes()
            self.assertEqual(payload[:24], header)
            streamed.append(payload[24:])
        self.assertEqual(b''.join(streamed), b''.join(records))

    def test_terminal_continuous_job_drains_unsealed_radio_segments(self):
        self.fixture(action='wireless.continuous', status='stopped', metadata={'native_runtime': {'sensitive': True}})
        directory = self.artifacts / 'job-1789330000-123'
        directory.mkdir(parents=True)
        name = 'phy1-f5180-ch36-r7.pcap'
        payload = b'final channel completed during stop\n'
        (directory / name).write_bytes(payload)
        (directory / 'continuous-phy1.txt').write_text(f'{name}\tphy1\t5180\t36\t{len(payload)}\n')
        self.seal()
        receipts = [json.loads(path.read_text()) for path in self.receipts()]
        segments = [item for item in receipts if 'segment' in item]
        self.assertEqual(len(segments), 1)
        segment = segments[0]
        self.assertEqual(segment['job']['state'], 'stopped')
        self.assertEqual(segment['segment']['phy'], 'phy1')
        self.assertEqual(segment['segment']['round'], 7)
        self.assertEqual(segment['artifacts'][0]['availability'], 'attached')
        self.assertEqual((self.outbox / segment['envelope_id'] / 'artifacts' / name).read_bytes(), payload)

    def test_live_all_radio_segment_identities_cannot_collide(self):
        self.fixture(action='wireless.continuous', status='running', metadata={'native_runtime': {'sensitive': True}})
        directory = self.artifacts / 'job-1789330000-123'
        directory.mkdir(parents=True)
        payload = b'same frequency and round on independent radios\n'
        names = ('phy0-f2412-ch1-r1.pcap', 'phy1-f2412-ch1-r1.pcap')
        for name in names:
            (directory / name).write_bytes(payload)
            self.segment(name)
        receipts = [json.loads(path.read_text()) for path in self.receipts()]
        self.assertEqual(len(receipts), 2)
        by_phy = {item['segment']['phy']: item for item in receipts}
        self.assertEqual(set(by_phy), {'phy0', 'phy1'})
        for phy, receipt in by_phy.items():
            self.assertEqual(receipt['segment']['frequency'], 2412)
            self.assertEqual(receipt['segment']['channel'], 1)
            self.assertEqual(receipt['segment']['round'], 1)
            self.assertEqual(receipt['segment']['index'], 1)
            self.assertEqual(receipt['artifacts'][0]['availability'], 'attached')
            self.assertEqual((self.outbox / receipt['envelope_id'] / 'artifacts' / receipt['segment']['name']).read_bytes(), payload)

    def test_common_worker_seals_only_completed_live_segments(self):
        source = (pathlib.Path(__file__).resolve().parents[1] / 'files/usr/libexec/ddk-v3-worker').read_text()
        self.assertIn('local function seal_live_segment(name)', source)
        self.assertIn('n.exec("/usr/libexec/ddk-input-sealer","segment",id,name)', source)
        self.assertIn('policy.ring_active', source)
        self.assertIn('policy.ring_completed', source)
        self.assertIn('policy.continuous_segments', source)
        self.assertIn('continuous%-phy', source)
        self.assertIn('local function poll_live_segments()', source)
        self.assertIn('poll_live_segments()', source)
        self.assertIn('stop_child()\n\tstop_monitor_segments()\n\tpoll_live_segments()', source)

    def test_common_worker_runs_monitor_segmenter_until_final_packet(self):
        source = (pathlib.Path(__file__).resolve().parents[1] / 'files/usr/libexec/ddk-v3-worker').read_text()
        self.assertIn('local function start_monitor_segments()', source)
        self.assertIn('n.exec("/usr/libexec/ddk-input-sealer","monitor",id)', source)
        self.assertIn('local function stop_monitor_segments()', source)
        self.assertIn('stop_child()\n\tstop_monitor_segments()', source)

    def test_live_segment_retry_and_wraparound_are_ordered_and_idempotent(self):
        self.fixture(action='capture.ring', status='running', metadata={'artifacts': [{'name': 'capture.pcap0', 'kind': 'pcap', 'content_type': 'application/vnd.tcpdump.pcap', 'storage': 'extroot', 'max_size': 1024}]})
        directory = self.artifacts / 'job-1789330000-123'
        directory.mkdir(parents=True)
        segment = directory / 'capture.pcap0'
        segment.write_bytes(b'first rotation content\n')
        self.segment('capture.pcap0')
        first_path = self.receipts()[0]
        first = json.loads(first_path.read_text())
        before = (first_path.read_bytes(), first_path.stat().st_mtime_ns)
        self.segment('capture.pcap0')
        self.assertEqual(len(self.receipts()), 1)
        self.assertEqual(before, (first_path.read_bytes(), first_path.stat().st_mtime_ns))
        segment.write_bytes(b'wrapped rotation has new content\n')
        self.segment('capture.pcap0')
        receipts = [json.loads(path.read_text()) for path in self.receipts()]
        self.assertEqual(len(receipts), 2)
        second = next(item for item in receipts if item['envelope_id'] != first['envelope_id'])
        self.assertNotEqual(first['artifacts'][0]['sha256'], second['artifacts'][0]['sha256'])
        self.assertGreater(second['segment']['order'], first['segment']['order'])
        self.assertEqual(second['segment']['index'], 0)

    def test_live_continuous_channel_segment_is_attached_without_sensitive_job_data(self):
        self.fixture(action='wireless.continuous', status='running', metadata={
            'options': {'phy': 'SENSITIVE-PHY-OPTION'},
            'native_runtime': {'sensitive': True},
            'artifacts': [{'name': 'continuous.txt', 'kind': 'text', 'content_type': 'text/plain', 'storage': 'extroot', 'max_size': 1048576}],
        })
        payload = b'completed channel six round three\n'
        directory = self.artifacts / 'job-1789330000-123'
        directory.mkdir(parents=True)
        segment = directory / 'ap-ch6-r3.pcap'
        segment.write_bytes(payload)
        self.segment('ap-ch6-r3.pcap')
        receipt_path = self.receipts()[0]
        receipt = json.loads(receipt_path.read_text())
        self.assertEqual(receipt['source']['action_id'], 'wireless.continuous')
        self.assertEqual(receipt['job']['state'], 'running')
        self.assertTrue(receipt['job']['partial'])
        self.assertEqual(receipt['segment'], {'name': 'ap-ch6-r3.pcap', 'index': 3, 'channel': 6, 'round': 3, 'order': segment.stat().st_mtime_ns})
        self.assertEqual(receipt['artifacts'][0]['availability'], 'attached')
        self.assertEqual((receipt_path.parent / 'artifacts/ap-ch6-r3.pcap').read_bytes(), payload)
        self.assertNotIn('SENSITIVE-PHY-OPTION', receipt_path.read_text())
        self.assertNotIn('public collector output', receipt_path.read_text())

    def test_live_ring_segment_seals_while_continuous_job_is_running(self):
        self.fixture(action='capture.ring', status='running', metadata={
            'options': {'filter': 'LIVE-SECRET-FILTER'},
            'artifacts': [{'name': 'capture.pcap0', 'kind': 'pcap', 'content_type': 'application/vnd.tcpdump.pcap', 'storage': 'extroot', 'max_size': 1024}],
        })
        payload = b'closed live ring segment\n'
        directory = self.artifacts / 'job-1789330000-123'
        directory.mkdir(parents=True)
        segment = directory / 'capture.pcap0'
        segment.write_bytes(payload)
        self.segment('capture.pcap0')
        receipt_path = self.receipts()[0]
        receipt = json.loads(receipt_path.read_text())
        self.assertEqual(receipt['schema'], 'field-evidence/v1')
        self.assertEqual(receipt['source']['action_id'], 'capture.ring')
        self.assertEqual(receipt['job'], {'id': 'job-1789330000-123', 'state': 'running', 'partial': True})
        self.assertEqual(receipt['segment']['name'], 'capture.pcap0')
        self.assertEqual(receipt['segment']['index'], 0)
        self.assertEqual(receipt['segment']['order'], segment.stat().st_mtime_ns)
        self.assertEqual(receipt['artifacts'], [{'name': 'capture.pcap0', 'kind': 'pcap', 'content_type': 'application/vnd.tcpdump.pcap', 'size': len(payload), 'sha256': hashlib.sha256(payload).hexdigest(), 'availability': 'attached'}])
        self.assertEqual((receipt_path.parent / 'artifacts/capture.pcap0').read_bytes(), payload)
        self.assertNotIn('LIVE-SECRET-FILTER', receipt_path.read_text())
        self.assertNotIn('public collector output', receipt_path.read_text())

    def test_outbox_free_space_reserve_is_explicit_and_lossless(self):
        self.worker.write_text(self.worker.read_text().replace('RECEIPT_MIN_FREE_BYTES = 104857600', 'RECEIPT_MIN_FREE_BYTES = 10 ** 30'))
        self.fixture()
        self.seal(ok=False)
        self.assertEqual(self.receipts(), [])
        self.assertEqual(json.loads((self.outbox / 'health.json').read_text())['reason'], 'free_space')
        self.assertTrue((self.jobs / 'job-1789330000-123/status').is_file())

    def test_outbox_byte_ceiling_includes_same_envelope_attachments(self):
        self.fixture()
        self.seal()
        first_size = self.receipts()[0].stat().st_size
        directory = self.fixture(job_id='job-1789330001-123', metadata={'artifacts': [{'name': 'native-output.txt', 'kind': 'text', 'content_type': 'text/plain', 'storage': 'tmp', 'max_size': 1024}]})
        payload = b'1234567890123456789012'
        (directory / 'native-output.txt').write_bytes(payload)
        self.seal(job_id='job-1789330001-123')
        second_receipt = next(path for path in self.receipts() if path.stat().st_size != first_size)
        second_size = second_receipt.stat().st_size
        actual_total = first_size + second_size + len(payload)
        shutil.rmtree(second_receipt.parent)
        (directory / 'evidence').unlink()
        self.worker.write_text(self.worker.read_text().replace('RECEIPT_OUTBOX_BYTE_LIMIT = 1024 * 1024 * 1024', f'RECEIPT_OUTBOX_BYTE_LIMIT = {actual_total - 1}'))
        self.seal(job_id='job-1789330001-123', ok=False)
        self.assertEqual(len(self.receipts()), 1)
        self.assertEqual(json.loads((self.outbox / 'health.json').read_text())['reason'], 'byte_ceiling')

    def test_outbox_byte_ceiling_is_explicit_and_lossless(self):
        self.worker.write_text(self.worker.read_text().replace('RECEIPT_OUTBOX_BYTE_LIMIT = 1024 * 1024 * 1024', 'RECEIPT_OUTBOX_BYTE_LIMIT = 100'))
        self.fixture()
        self.seal(ok=False)
        self.assertEqual(self.receipts(), [])
        health = json.loads((self.outbox / 'health.json').read_text())
        self.assertTrue(health['overflow'])
        self.assertEqual(health['reason'], 'byte_ceiling')
        self.assertTrue((self.jobs / 'job-1789330000-123/status').is_file())

    def test_outbox_entry_ceiling_is_explicit_and_lossless(self):
        self.worker.write_text(self.worker.read_text().replace('RECEIPT_OUTBOX_ENTRY_LIMIT = 1024', 'RECEIPT_OUTBOX_ENTRY_LIMIT = 1'))
        self.fixture()
        self.seal()
        self.fixture(job_id='job-1789330001-123')
        self.seal(job_id='job-1789330001-123', ok=False)
        self.assertEqual(len(self.receipts()), 1)
        health = json.loads((self.outbox / 'health.json').read_text())
        self.assertEqual(health['schema'], 'field-evidence-health/v1')
        self.assertTrue(health['overflow'])
        self.assertTrue((self.jobs / 'job-1789330001-123/status').is_file())

    def test_successful_seal_clears_the_overflow_flag(self):
        self.worker.write_text(self.worker.read_text().replace('RECEIPT_OUTBOX_ENTRY_LIMIT = 1024', 'RECEIPT_OUTBOX_ENTRY_LIMIT = 1'))
        self.fixture()
        self.seal()
        self.fixture(job_id='job-1789330001-123')
        self.seal(job_id='job-1789330001-123', ok=False)
        self.assertTrue(json.loads((self.outbox / 'health.json').read_text())['overflow'])
        shutil.rmtree(self.receipts()[0].parent)
        self.seal(job_id='job-1789330001-123')
        health = json.loads((self.outbox / 'health.json').read_text())
        self.assertFalse(health['overflow'])
        self.assertEqual(health['schema'], 'field-evidence-health/v1')

    def test_attachment_budget_is_bounded_per_job(self):
        directory = self.fixture(metadata={'artifacts': [
            {'name': 'first.bin', 'kind': 'binary', 'content_type': 'application/octet-stream', 'storage': 'tmp', 'max_size': 16777216},
            {'name': 'second.bin', 'kind': 'binary', 'content_type': 'application/octet-stream', 'storage': 'tmp', 'max_size': 16777216},
        ]})
        payload = b'Z' * (32 * 1024 * 1024 + 1)
        (directory / 'first.bin').write_bytes(payload)
        (directory / 'second.bin').write_bytes(payload)
        self.seal()
        receipt = self.receipt()
        self.assertEqual([item['availability'] for item in receipt['artifacts']], ['attached', 'remote'])
        attached = self.outbox / receipt['envelope_id'] / 'artifacts'
        self.assertTrue((attached / 'first.bin').is_file())
        self.assertFalse((attached / 'second.bin').exists())

    def test_receipt_never_exceeds_256_kib(self):
        self.fixture(action='x' * 300000)
        self.seal(ok=False)
        self.assertEqual(self.receipts(), [])
        self.assertEqual(list(self.outbox.glob('.next-*')), [])

    def test_common_terminal_path_seals_before_retention_delete(self):
        source = (pathlib.Path(__file__).resolve().parents[1] / 'files/usr/libexec/ddk-console').read_text()
        self.assertIn('local function seal_field_evidence(job_id, nowait)', source)
        self.assertIn('nixio.exec("/usr/libexec/ddk-input-sealer","receipt",job_id)', source)
        self.assertNotIn('if runtime_policy.terminal(status) then seal_field_evidence(job_id) end', source)
        self.assertIn('local evidence_sealed = not runtime_policy.terminal(state) or fs.lstat(marker) ~= nil', source)
        self.assertIn('if not active and not evidence_sealed and now - mtime > 5 and seals < 1 then', source)
        self.assertIn('if not active and evidence_sealed and now - mtime > JOB_MAX_AGE then', source)
        self.assertIn('if not retained[index].active and retained[index].evidence_sealed then remove_tree', source)
        self.assertIn('if not seal_field_evidence(job_id) then return nil, "Unable to seal field evidence before deletion" end', source)

    def test_unknown_future_action_gets_private_generic_receipt(self):
        self.fixture(action='future.collector_v99', metadata={'options': {'token': 'UNKNOWN-ACTION-SECRET'}})
        self.seal()
        receipt = self.receipt()
        self.assertEqual(receipt['source']['action_id'], 'future.collector_v99')
        self.assertEqual(receipt['summary'], {'kind': 'generic_job_receipt'})
        self.assertNotIn('UNKNOWN-ACTION-SECRET', self.receipts()[0].read_text())

    def test_budget_exceeded_artifact_marks_complete_job_partial(self):
        directory = self.fixture(metadata={'artifacts': [{'name': 'native-output.txt', 'kind': 'text', 'content_type': 'text/plain', 'storage': 'tmp', 'max_size': 4}]})
        (directory / 'native-output.txt').write_bytes(b'final write exceeded budget\n')
        self.seal()
        receipt = self.receipt()
        self.assertTrue(receipt['job']['partial'])
        self.assertEqual(receipt['artifacts'][0]['availability'], 'attached')

    def test_missing_artifact_is_expired_and_marks_receipt_partial(self):
        self.fixture(metadata={'artifacts': [{'name': 'missing.pcap', 'kind': 'pcap', 'content_type': 'application/vnd.tcpdump.pcap', 'storage': 'extroot', 'max_size': 1024}]})
        self.seal()
        receipt = self.receipt()
        self.assertTrue(receipt['job']['partial'])
        self.assertEqual(receipt['artifacts'], [{'name': 'missing.pcap', 'kind': 'pcap', 'content_type': 'application/vnd.tcpdump.pcap', 'size': None, 'sha256': None, 'availability': 'expired'}])

    def test_sensitive_job_never_exports_options_stdout_or_payload(self):
        directory = self.fixture(metadata={
            'options': {'password': 'OPTION-SECRET-7f3a'},
            'native_runtime': {'sensitive': True},
            'input_uploads': [{'original_name': 'sealed-secret.bin', 'sha256': 'abc123'}],
            'artifacts': [{'name': 'native-output.txt', 'kind': 'text', 'content_type': 'text/plain', 'storage': 'tmp', 'max_size': 1024}],
        })
        (directory / 'stdout').write_text('STDOUT-SECRET-91bf\n')
        (directory / 'native-output.txt').write_bytes(b'sensitive payload\n')
        self.seal()
        receipt_path = self.receipts()[0]
        encoded = receipt_path.read_text()
        self.assertNotIn('OPTION-SECRET-7f3a', encoded)
        self.assertNotIn('STDOUT-SECRET-91bf', encoded)
        self.assertNotIn('sealed-secret.bin', encoded)
        receipt = json.loads(encoded)
        self.assertEqual(receipt['privacy'], {'options': True, 'stdout': True, 'location': True, 'payload': True})
        self.assertEqual(receipt['artifacts'][0]['availability'], 'remote')
        self.assertFalse((receipt_path.parent / 'artifacts').exists())

    def test_duplicate_seal_is_byte_for_byte_idempotent(self):
        directory = self.fixture(metadata={'artifacts': [{'name': 'native-output.txt', 'kind': 'text', 'content_type': 'text/plain', 'storage': 'tmp', 'max_size': 1024}]})
        (directory / 'native-output.txt').write_bytes(b'duplicate-safe evidence\n')
        self.seal()
        receipt_path = self.receipts()[0]
        attached_path = receipt_path.parent / 'artifacts/native-output.txt'
        before = (receipt_path.read_bytes(), receipt_path.stat().st_mtime_ns, attached_path.read_bytes(), attached_path.stat().st_mtime_ns)
        shutil.rmtree(directory)
        self.seal()
        after = (receipt_path.read_bytes(), receipt_path.stat().st_mtime_ns, attached_path.read_bytes(), attached_path.stat().st_mtime_ns)
        self.assertEqual(before, after)
        self.assertEqual(len(self.receipts()), 1)

    def test_oversized_artifact_is_hashed_but_stays_remote(self):
        job_id = 'job-1789330000-123'
        self.fixture(metadata={'artifacts': [{'name': 'capture.pcap', 'kind': 'pcap', 'content_type': 'application/vnd.tcpdump.pcap', 'storage': 'extroot', 'max_size': 67108864}]})
        payload = b'X' * (64 * 1024 * 1024 + 1)
        directory = self.artifacts / job_id
        directory.mkdir(parents=True)
        (directory / 'capture.pcap').write_bytes(payload)
        self.seal()
        receipt = self.receipt()
        self.assertEqual(receipt['artifacts'], [{'name': 'capture.pcap', 'kind': 'pcap', 'content_type': 'application/vnd.tcpdump.pcap', 'size': len(payload), 'sha256': hashlib.sha256(payload).hexdigest(), 'availability': 'remote'}])
        self.assertFalse((self.outbox / receipt['envelope_id'] / 'artifacts').exists())
        self.assertEqual((directory / 'capture.pcap').read_bytes(), payload)

    def test_small_artifact_is_hashed_and_attached(self):
        directory = self.fixture(metadata={'artifacts': [{'name': 'native-output.txt', 'kind': 'text', 'content_type': 'text/plain', 'storage': 'tmp', 'max_size': 1024}]})
        payload = b'public small evidence\n'
        (directory / 'native-output.txt').write_bytes(payload)
        self.seal()
        receipt = self.receipt()
        self.assertEqual(receipt['artifacts'], [{'name': 'native-output.txt', 'kind': 'text', 'content_type': 'text/plain', 'size': len(payload), 'sha256': hashlib.sha256(payload).hexdigest(), 'availability': 'attached'}])
        attached = self.outbox / receipt['envelope_id'] / 'artifacts/native-output.txt'
        self.assertEqual(attached.read_bytes(), payload)
        self.assertFalse(receipt['job']['partial'])

    def test_stopped_and_failed_jobs_remain_partial_receipts(self):
        for index, status in enumerate(('stopped', 'failed'), start=1):
            with self.subTest(status=status):
                job_id = f'job-178933000{index}-123'
                self.fixture(job_id=job_id, status=status)
                self.seal(job_id)
                receipt = self.receipt()
                self.assertEqual(receipt['job'], {'id': job_id, 'state': status, 'partial': True})
                (self.outbox / next(path.name for path in self.outbox.iterdir() if path.is_dir()) / 'receipt.json').unlink()
                for path in self.outbox.iterdir():
                    if path.is_dir():
                        path.rmdir()

    def test_complete_job_seals_generic_receipt(self):
        self.fixture()
        self.seal()
        receipt = self.receipt()
        self.assertEqual(receipt['schema'], 'field-evidence/v1')
        self.assertEqual(receipt['source'], {'type': 'x750', 'id': 'x750', 'action_id': 'network.fping', 'collector_version': '4.2.1'})
        self.assertEqual(receipt['job'], {'id': 'job-1789330000-123', 'state': 'complete', 'partial': False})
        self.assertEqual(receipt['time']['observed_at'], 1789330000)
        self.assertEqual(receipt['time']['started_at'], 1789330000)
        self.assertIsInstance(receipt['time']['ended_at'], int)
        self.assertEqual(receipt['summary'], {'kind': 'generic_job_receipt'})
        self.assertEqual(receipt['artifacts'], [])
        self.assertNotIn('options', receipt)
        self.assertNotIn('stdout', receipt)

    def test_raw_segments_are_sealed_as_artifacts(self):
        job_id = 'job-1789330000-123'
        self.fixture(job_id)
        raw = self.artifacts / job_id
        raw.mkdir(parents=True)
        (raw / 'raw-0001.txt').write_text('line one\n# end 2026-12-28T00:00:00Z lines=1 bytes=9 sha256=0 dropped=0\n')
        (raw / 'raw-0002.txt').write_text('line two\n')
        self.seal(job_id)
        receipt = self.receipt()
        items = {item['name']: item for item in receipt['artifacts']}
        self.assertEqual(sorted(items), ['raw-0001.txt', 'raw-0002.txt'])
        self.assertEqual(items['raw-0001.txt']['kind'], 'raw_output')
        self.assertEqual(items['raw-0001.txt']['content_type'], 'text/plain')
        self.assertEqual(items['raw-0001.txt']['availability'], 'attached')
        self.assertEqual(items['raw-0002.txt']['availability'], 'attached')


if __name__ == '__main__':
    unittest.main()
