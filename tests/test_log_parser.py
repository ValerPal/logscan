"""Тесты для modules.log_parser."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from modules.log_parser import (
    extract_ips,
    extract_ipv6,
    extract_sha256,
    parse_log_file,
    parse_log_text,
)


# SHA256 удобно генерировать в тестах — 64 hex-символа.
SHA_A = 'a' * 64
SHA_B = 'b' * 64
SHA_UPPER = 'A' * 64  # тот же, что a*64 после .lower()


class TestExtractIPv4(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(
            extract_ips('conn from 8.8.8.8 port 443'),
            ['8.8.8.8'],
        )

    def test_multiple_unique(self):
        text = '1.1.1.1 and 8.8.8.8 and 1.1.1.1 again'
        self.assertEqual(extract_ips(text), ['1.1.1.1', '8.8.8.8'])

    def test_invalid_octets_rejected(self):
        self.assertEqual(extract_ips('999.999.999.999'), [])

    def test_boundary_not_captured_from_longer(self):
        # (?![\d.]) не даёт «выкусить» IP из 1.2.3.4.5
        self.assertEqual(extract_ips('1.2.3.4.5'), [])

    def test_port_suffix(self):
        self.assertEqual(
            extract_ips('failed login from 10.1.2.3:22'),
            ['10.1.2.3'],
        )

    def test_none(self):
        self.assertEqual(extract_ips('no ips here'), [])


class TestExtractIPv6(unittest.TestCase):
    def test_full(self):
        self.assertIn(
            '2001:0db8:85a3:0000:0000:8a2e:0370:7334',
            extract_ipv6('addr 2001:0db8:85a3:0000:0000:8a2e:0370:7334 ok'),
        )

    def test_compressed(self):
        self.assertIn(
            '2001:db8::1',
            extract_ipv6('addr 2001:db8::1 ok'),
        )

    def test_loopback(self):
        self.assertIn('::1', extract_ipv6('localhost ::1 used'))

    def test_link_local(self):
        self.assertIn('fe80::1', extract_ipv6('fe80::1 iface'))

    def test_mac_address_not_matched(self):
        # aa:bb:cc:dd:ee:ff — валидная IPv6-строка по regex, но не IPv6.
        # ipaddress должен отклонить.
        self.assertEqual(extract_ipv6('aa:bb:cc:dd:ee:ff'), [])

    def test_uppercase_normalized(self):
        self.assertIn('2001:db8::1', extract_ipv6('2001:DB8::1'))


class TestExtractSha256(unittest.TestCase):
    def test_simple(self):
        self.assertEqual(extract_sha256(f'hash={SHA_A}'), [SHA_A])

    def test_uppercase_normalized(self):
        self.assertEqual(extract_sha256(SHA_UPPER), [SHA_A])

    def test_short_rejected(self):
        self.assertEqual(extract_sha256('a' * 63), [])

    def test_long_rejected_by_boundary(self):
        # 65 hex-символов не должны дать «подстроку» из 64
        self.assertEqual(extract_sha256('a' * 65), [])

    def test_multiple_unique(self):
        self.assertEqual(
            extract_sha256(f'{SHA_A} and {SHA_B} and {SHA_A}'),
            sorted([SHA_A, SHA_B]),
        )

    def test_non_hex_rejected(self):
        self.assertEqual(extract_sha256('g' * 64), [])


class TestVersionFiltering(unittest.TestCase):
    def test_prefixed_v(self):
        data = parse_log_text('installing pkg v1.2.3.4', source='x')
        self.assertEqual(data['ipv4'], [])

    def test_prefixed_version_word(self):
        data = parse_log_text('version 1.2.3.4 released', source='x')
        self.assertEqual(data['ipv4'], [])

    def test_prefixed_release(self):
        data = parse_log_text('release: 1.2.3.4', source='x')
        self.assertEqual(data['ipv4'], [])

    def test_suffixed_rc(self):
        data = parse_log_text('build 1.2.3.4-rc1', source='x')
        self.assertEqual(data['ipv4'], [])

    def test_ip_inside_real_message_not_filtered(self):
        # "from" не является маркером версии
        data = parse_log_text(
            'conn from 1.2.3.4 port 443',
            source='x',
        )
        self.assertEqual(data['ipv4'], ['1.2.3.4'])


class TestPrivateFiltering(unittest.TestCase):
    def test_rfc1918(self):
        data = parse_log_text(
            'a 10.0.0.1 b 172.16.0.1 c 192.168.1.1', source='x',
        )
        self.assertEqual(data['ipv4'], [])

    def test_loopback(self):
        data = parse_log_text('127.0.0.1 called', source='x')
        self.assertEqual(data['ipv4'], [])

    def test_link_local_v4(self):
        data = parse_log_text('169.254.1.1', source='x')
        self.assertEqual(data['ipv4'], [])

    def test_cgnat(self):
        data = parse_log_text('100.64.0.1', source='x')
        self.assertEqual(data['ipv4'], [])

    def test_ipv6_loopback(self):
        data = parse_log_text('ping ::1', source='x')
        self.assertEqual(data['ipv6'], [])

    def test_ipv6_link_local(self):
        data = parse_log_text('fe80::1', source='x')
        self.assertEqual(data['ipv6'], [])

    def test_public_passes(self):
        data = parse_log_text('8.8.8.8 and 2001:db8::1', source='x')
        # 2001:db8::/32 — documentation, is_global == False.
        # 8.8.8.8 — публичный.
        self.assertEqual(data['ipv4'], ['8.8.8.8'])
        self.assertEqual(data['ipv6'], [])


class TestTimestamps(unittest.TestCase):
    def test_iso_z(self):
        data = parse_log_text(
            '2024-01-15T10:30:45Z conn 8.8.8.8', source='x',
        )
        self.assertEqual(
            data['findings'][0]['timestamp'],
            '2024-01-15T10:30:45+00:00',
        )

    def test_iso_offset(self):
        data = parse_log_text(
            '2024-01-15T13:30:45+03:00 conn 8.8.8.8', source='x',
        )
        self.assertEqual(
            data['findings'][0]['timestamp'],
            '2024-01-15T10:30:45+00:00',
        )

    def test_iso_with_millis(self):
        data = parse_log_text(
            '2024-01-15T10:30:45.123Z 8.8.8.8', source='x',
        )
        self.assertIsNotNone(data['findings'][0]['timestamp'])

    def test_apache_format(self):
        data = parse_log_text(
            '1.2.3.4 - - [15/Jan/2024:10:30:45 +0000] "GET /"',
            source='x',
        )
        self.assertIsNotNone(data['findings'][0]['timestamp'])

    def test_no_timestamp(self):
        data = parse_log_text('conn 8.8.8.8', source='x')
        self.assertIsNone(data['findings'][0]['timestamp'])


class TestDeduplication(unittest.TestCase):
    def test_first_raw_line_wins(self):
        text = (
            'first mention 8.8.8.8\n'
            '2024-01-15T10:30:45Z second mention 8.8.8.8\n'
        )
        data = parse_log_text(text, source='x')
        self.assertEqual(len(data['findings']), 1)
        self.assertEqual(data['findings'][0]['raw_line'], 'first mention 8.8.8.8')

    def test_timestamp_upgraded_from_later_line(self):
        text = (
            'first mention 8.8.8.8\n'
            '2024-01-15T10:30:45Z second mention 8.8.8.8\n'
            '2024-01-15T10:31:00Z third mention 8.8.8.8\n'
        )
        data = parse_log_text(text, source='x')
        f = data['findings'][0]
        self.assertEqual(f['raw_line'], 'first mention 8.8.8.8')
        # timestamp подтянут из второй строки (первый с timestamp)
        self.assertEqual(f['timestamp'], '2024-01-15T10:30:45+00:00')

    def test_timestamp_does_not_overwrite(self):
        text = (
            '2024-01-15T10:30:45Z first 8.8.8.8\n'
            '2024-01-15T11:00:00Z later 8.8.8.8\n'
        )
        data = parse_log_text(text, source='x')
        self.assertEqual(
            data['findings'][0]['timestamp'],
            '2024-01-15T10:30:45+00:00',
        )

    def test_different_types_not_confused(self):
        data = parse_log_text(
            f'8.8.8.8 and {SHA_A}', source='x',
        )
        self.assertEqual(len(data['findings']), 2)


class TestParseLogFile(unittest.TestCase):
    def _write(self, content: str) -> Path:
        fd, path = tempfile.mkstemp(suffix='.log')
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(content)
        self.addCleanup(os.unlink, path)
        return Path(path)

    def test_basic(self):
        p = self._write(
            '2024-01-15T10:30:45Z conn 8.8.8.8\n'
            f'hash {SHA_A}\n'
        )
        data = parse_log_file(p)
        self.assertEqual(data['ipv4'], ['8.8.8.8'])
        self.assertEqual(data['sha256'], [SHA_A])
        self.assertEqual(len(data['findings']), 2)

    def test_file_metadata(self):
        p = self._write('8.8.8.8\n')
        data = parse_log_file(p)
        f = data['findings'][0]
        self.assertTrue(Path(f['file_path']).is_absolute())
        self.assertIsInstance(f['file_inode'], int)
        self.assertIn('T', f['file_mtime'])  # ISO 8601 UTC

    def test_missing_file(self):
        with self.assertRaises(FileNotFoundError):
            parse_log_file('/nonexistent/path/to/file.log')

    def test_empty_file(self):
        p = self._write('')
        data = parse_log_file(p)
        self.assertEqual(data['ipv4'], [])
        self.assertEqual(data['ipv6'], [])
        self.assertEqual(data['sha256'], [])
        self.assertEqual(data['findings'], [])

    def test_relative_path_becomes_absolute(self):
        p = self._write('8.8.8.8\n')
        rel = os.path.relpath(p)
        data = parse_log_file(rel)
        self.assertTrue(Path(data['findings'][0]['file_path']).is_absolute())


class TestParseLogText(unittest.TestCase):
    def test_source_in_file_path(self):
        data = parse_log_text('8.8.8.8', source='my.log')
        self.assertEqual(data['findings'][0]['file_path'], 'my.log')
        self.assertIsNone(data['findings'][0]['file_inode'])
        self.assertIsNone(data['findings'][0]['file_mtime'])

    def test_no_source(self):
        data = parse_log_text('8.8.8.8')
        self.assertIsNone(data['findings'][0]['file_path'])

    def test_multiline(self):
        data = parse_log_text('8.8.8.8\n1.1.1.1\n', source='x')
        self.assertEqual(set(data['ipv4']), {'1.1.1.1', '8.8.8.8'})


class TestReturnContract(unittest.TestCase):
    def test_keys(self):
        data = parse_log_text('', source='x')
        self.assertEqual(
            set(data.keys()),
            {'findings', 'ipv4', 'ipv6', 'sha256'},
        )

    def test_finding_fields(self):
        data = parse_log_text('8.8.8.8', source='x')
        f = data['findings'][0]
        for key in (
            'indicator', 'indicator_type', 'raw_line', 'timestamp',
            'file_path', 'file_inode', 'file_mtime',
        ):
            self.assertIn(key, f)
        self.assertEqual(f['indicator_type'], 'ipv4')

    def test_derived_lists_match_findings(self):
        data = parse_log_text('8.8.8.8 and 1.1.1.1', source='x')
        self.assertEqual(
            sorted(data['ipv4']),
            sorted([f['indicator'] for f in data['findings']
                    if f['indicator_type'] == 'ipv4']),
        )


if __name__ == '__main__':
    unittest.main()