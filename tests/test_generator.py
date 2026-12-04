import io
import json
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
import zipfile

from scripts.generate_index import asset_game_version, embedded_manifest, generate, inspect_zip, main, release_version, resolve_dependencies, sha256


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

    def test_mod_version_uses_manifest_and_game_version_uses_asset_name(self):
        self.assertEqual(release_version('v5.2', MANIFEST), '1.2.3')
        self.assertEqual(release_version('0.2.0', MANIFEST), '1.2.3')
        self.assertEqual(release_version('nightly', MANIFEST), '1.2.3')
        stale = {**MANIFEST, 'gameVersion': '1.38.0'}
        self.assertEqual(asset_game_version('SmartSongSuggest-1.40.8.zip', stale), '1.40.8')
        self.assertEqual(asset_game_version('Proxy-0.1.0-bs1.40.8-abcdef.zip', stale), '1.40.8')
        self.assertEqual(asset_game_version('Release.zip', stale), '1.38.0')

    def test_release_numbering_does_not_override_mod_version(self):
        # Reproduce SmartSongSuggest's legacy release tags and duplicate mod versions.
        releases = []
        payloads = {}
        for tag, version, games in (
            ('2.4.7', '2.4.7', ('1.40.8', '1.44.1')),
            ('v5.2', '2.3.1', ('1.40.8',)),
            ('v5.1', '2.3.0', ('1.40.8',)),
            ('v5', '2.2.0', ('1.40.8',)),
            ('v4', '2.2.0', ('1.40.8',)),
            ('v3', '2.1.1', ('1.40.8',)),
        ):
            assets = []
            for game in games:
                name = f'Example-{game}.zip'
                url = f'https://github.com/owner/example/releases/download/{tag}/{name}'
                manifest = {**MANIFEST, 'version': version, 'gameVersion': '1.38.0', 'dependsOn': {}}
                payloads[url] = archive([('Plugins/Example.dll', assembly(manifest))])
                assets.append({'name': name, 'browser_download_url': url})
            releases.append({'tag_name': tag, 'assets': assets})
        config = {'repository': {'id': 'example'}, 'mods': [{'repo': 'owner/example'}]}
        with patch('scripts.generate_index.releases', return_value=iter(releases)), \
             patch('scripts.generate_index.download_asset', side_effect=lambda asset, cache: payloads[asset['browser_download_url']]), \
             patch('builtins.print'):
            versions = generate(config, Path('unused'))['packages'][0]['versions']
        self.assertEqual([(v['version'], v['gameVersions'][0]) for v in versions], [
            ('2.4.7', '1.40.8'), ('2.4.7', '1.44.1'), ('2.3.1', '1.40.8'),
            ('2.3.0', '1.40.8'), ('2.2.0', '1.40.8'), ('2.1.1', '1.40.8'),
        ])
        self.assertIn('/v5/', next(v['downloadUrl'] for v in versions if v['version'] == '2.2.0'))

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
        with patch('builtins.print') as warning:
            self.assertEqual(resolve_dependencies(MANIFEST, {}, {}, {'1.40.8': [], '__all__': []}), ['BSIPA'])
        self.assertIn('missing-dependency', warning.call_args.args[0])

    def test_unknown_dependency_is_retained_alongside_resolved_dependencies(self):
        manifest = {**MANIFEST, 'dependsOn': {'BSIPA': '^4.3.5', 'ExternalMod': '^1.0.0', 'LocalMod': '^1.0.0'}}
        catalogs = {'1.40.8': [{'project': {'id': 1, 'name': 'BSIPA'}}], '__all__': []}
        with patch('builtins.print') as warning:
            self.assertEqual(resolve_dependencies(manifest, {'LocalMod': {}}, {}, catalogs),
                             ['ExternalMod', 'LocalMod', 'beatmods:1'])
        warning.assert_called_once()
        self.assertIn('ExternalMod', warning.call_args.args[0])

    def test_catalog_failure_is_not_treated_as_unknown_dependency(self):
        with patch('scripts.generate_index.fetch_json', side_effect=OSError('network unavailable')):
            with self.assertRaisesRegex(OSError, 'network unavailable'):
                resolve_dependencies(MANIFEST, {}, {}, {})

    def test_counters_override_without_compatible_catalog_entry(self):
        config = {'dependencyOverrides': {'Counters+': 'beatmods:37'}}
        manifest = {**MANIFEST, 'dependsOn': {'Counters+': '^2.3.10'}}
        with patch('scripts.generate_index.fetch_json') as fetch:
            self.assertEqual(resolve_dependencies(manifest, {}, config, {}), ['beatmods:37'])
        fetch.assert_not_called()

    def test_resolves_counters_from_general_catalog_and_caches_lookup(self):
        manifest = {**MANIFEST, 'dependsOn': {'Counters+': '^2.3.10'}}
        catalogs = {'1.40.8': [], '1.44.1': []}
        with patch('scripts.generate_index.fetch_json', return_value=[{'project': {'id': 37, 'name': 'Counters+'}}]) as fetch, \
             patch('builtins.print') as warning:
            self.assertEqual(resolve_dependencies(manifest, {}, {}, catalogs), ['beatmods:37'])
            self.assertEqual(resolve_dependencies({**manifest, 'gameVersion': '1.44.1'}, {}, {}, catalogs), ['beatmods:37'])
        fetch.assert_called_once()
        self.assertNotIn('gameVersion=', fetch.call_args.args[0])
        self.assertIn('not listed for BS 1.40.8', warning.call_args_list[0].args[0])

    def test_ambiguous_dependency_fails_without_guessing(self):
        entries = [{'project': {'id': 1, 'name': 'BSIPA'}}, {'project': {'id': 2, 'name': 'BSIPA'}}]
        for catalogs in ({'1.40.8': entries}, {'1.40.8': [], '__all__': entries}):
            with self.subTest(catalogs=catalogs), patch('scripts.generate_index.fetch_json') as fetch:
                with self.assertRaisesRegex(ValueError, 'ambiguous project IDs'):
                    resolve_dependencies(MANIFEST, {}, {}, catalogs)
                fetch.assert_not_called()

    def test_alias_resolves_from_general_catalog(self):
        manifest = {**MANIFEST, 'dependsOn': {'BeatSaberMarkupLanguage': '^1.12.0'}}
        catalogs = {'1.40.8': [], '__all__': [{'project': {'id': 96, 'name': 'BSML'}}]}
        with patch('builtins.print'):
            self.assertEqual(resolve_dependencies(manifest, {}, {'dependencyAliases': {'BeatSaberMarkupLanguage': 'BSML'}}, catalogs), ['beatmods:96'])

    def test_manifest_name_takes_priority_over_legacy_alias(self):
        manifest = {**MANIFEST, 'dependsOn': {'BeatSaberMarkupLanguage': '^1.14.1'}}
        config = {'dependencyAliases': {'BeatSaberMarkupLanguage': 'BSML'}}
        entries = [{'project': {'id': 86, 'name': 'BSML'}},
                   {'project': {'id': 96, 'name': 'BeatSaberMarkupLanguage'}}]
        for catalogs in ({'1.40.8': entries}, {'1.40.8': [], '__all__': entries}):
            with self.subTest(catalogs=catalogs), patch('builtins.print'):
                self.assertEqual(resolve_dependencies(manifest, {}, config, catalogs), ['beatmods:96'])

    def test_two_mods_require_explicit_selection(self):
        other = {**MANIFEST, 'id': 'Other'}
        data = archive([('Plugins/Example.dll', assembly(MANIFEST)), ('Plugins/Other.dll', assembly(other))])
        with self.assertRaises(ValueError):
            inspect_zip(data)
        self.assertEqual(inspect_zip(data, 'Example')[0]['id'], 'Example')


if __name__ == '__main__':
    unittest.main()
