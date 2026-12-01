import io
import json
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import zipfile

from scripts.generate_index import asset_game_version, embedded_manifest, inspect_zip, main, release_version, resolve_dependencies, sha256


def assembly(manifest):
    """Small PE32 image with a CLR resource directory, no executable code."""
    data = bytearray(4096)
    data[:2] = b'MZ'
    struct.pack_into('<I', data, 0x3C, 0x80)
    data[0x80:0x84] = b'PE\0\0'
    struct.pack_into('<H', data, 0x86, 1)
    struct.pack_into('<H', data, 0x94, 224)
    struct.pack_into('<H', data, 0x98, 0x10B)
    struct.pack_into('<II', data, 0x98 + 96 + 14 * 8, 0x2000, 72)
    struct.pack_into('<IIII', data, 0x98 + 224 + 8, 2048, 0x2000, 2048, 512)
    encoded = json.dumps(manifest).encode()
    struct.pack_into('<II', data, 512 + 24, 0x2100, len(encoded) + 4)
    struct.pack_into('<I', data, 768, len(encoded))
    data[772:772 + len(encoded)] = encoded
    return bytes(data)


MANIFEST = {'id': 'Example', 'name': 'Example', 'version': '1.2.3',
            'gameVersion': '1.40.8', 'dependsOn': {'BSIPA': '^4.3.5'}}


def archive(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, 'w') as zipped:
        for path, payload in entries:
            zipped.writestr(path, payload)
    return output.getvalue()


class GeneratorTests(unittest.TestCase):
    def test_failed_build_keeps_previous_index(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            config = root / 'mods.json'
            output = root / 'index.json'
            config.write_text('{}', encoding='utf-8')
            output.write_text('previous good index', encoding='utf-8')
            with patch.object(sys, 'argv', ['generate_index.py', '--config', str(config), '--output', str(output)]), \
                 patch('scripts.generate_index.generate', side_effect=ValueError('bad release')):
                with self.assertRaisesRegex(ValueError, 'bad release'):
                    main()
            self.assertEqual(output.read_text(encoding='utf-8'), 'previous good index')

    def test_stale_manifests_use_release_tag_and_asset_game(self):
        self.assertEqual(release_version('v5.2', MANIFEST), '5.2.0')
        self.assertEqual(release_version('0.2.0', MANIFEST), '0.2.0')
        self.assertEqual(release_version('nightly', MANIFEST), '1.2.3')
        stale = {**MANIFEST, 'gameVersion': '1.38.0'}
        self.assertEqual(asset_game_version('SmartSongSuggest-1.40.8.zip', stale), '1.40.8')
        self.assertEqual(asset_game_version('Proxy-0.1.0-bs1.40.8-abcdef.zip', stale), '1.40.8')
        self.assertEqual(asset_game_version('Release.zip', stale), '1.38.0')

    def test_embedded_manifest_and_installed_hashes(self):
        dll = assembly(MANIFEST)
        data = archive([('Plugins/Example.dll', dll), ('Libs/Helper.dll', b'helper')])
        manifest, files = inspect_zip(data)
        self.assertEqual(manifest, MANIFEST)
        self.assertEqual(files, [{'path': 'Libs/Helper.dll', 'hash': sha256(b'helper')},
                                 {'path': 'Plugins/Example.dll', 'hash': sha256(dll)}])

    def test_invalid_assemblies_are_not_executed(self):
        for data in (b'', b'MZ', b'MZ' + b'\xff' * 100, b'not a dll'):
            self.assertIsNone(embedded_manifest(data))

    def test_unsafe_and_unsupported_entries_fail(self):
        for name in ('../Example.dll', '/Plugins/Example.dll', 'Plugins/../Example.dll',
                     'Plugins/C:bad.dll', 'UserData/settings.json'):
            with self.subTest(name=name), self.assertRaises(ValueError):
                inspect_zip(archive([('Plugins/Example.dll', assembly(MANIFEST)), (name, b'x')]))

    def test_explicit_userdata_exclusion(self):
        data = archive([('Plugins/Example.dll', assembly(MANIFEST)), ('UserData/Example/data.json', b'{}')])
        _, files = inspect_zip(data, ignore_prefixes=('UserData/Example/',))
        self.assertEqual([f['path'] for f in files], ['Plugins/Example.dll'])

    def test_windows_zip_directories_on_linux(self):
        # Linux preserves backslashes in ZIP names and is_dir recognizes only '/'.
        with patch.object(zipfile.os, 'sep', '/'), \
             patch.object(zipfile.ZipInfo, 'is_dir', lambda entry: entry.filename.endswith('/')):
            data = archive([
                ('Plugins\\', b''),
                ('Plugins\\Example.dll', assembly(MANIFEST)),
                ('UserData\\Example\\BeatLeaderData\\', b''),
                ('UserData\\Example\\BeatLeaderData\\data.json', b'{}'),
            ])
            _, files = inspect_zip(data, ignore_prefixes=('UserData/Example/',))
        self.assertEqual([f['path'] for f in files], ['Plugins/Example.dll'])

    def test_dependency_resolution_and_unknown_dependency(self):
        catalogs = {'1.40.8': [{'project': {'id': 1, 'name': 'BSIPA'}}]}
        self.assertEqual(resolve_dependencies(MANIFEST, {}, {}, catalogs), ['beatmods:1'])
        self.assertEqual(resolve_dependencies(MANIFEST, {'BSIPA': {}}, {}, {}), ['BSIPA'])
        with self.assertRaisesRegex(ValueError, 'Cannot resolve dependency'):
            resolve_dependencies(MANIFEST, {}, {}, {'1.40.8': []})

    def test_two_mods_require_explicit_selection(self):
        other = {**MANIFEST, 'id': 'Other'}
        data = archive([('Plugins/Example.dll', assembly(MANIFEST)), ('Plugins/Other.dll', assembly(other))])
        with self.assertRaises(ValueError):
            inspect_zip(data)
        self.assertEqual(inspect_zip(data, 'Example')[0]['id'], 'Example')


if __name__ == '__main__':
    unittest.main()
