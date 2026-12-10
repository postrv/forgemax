import unittest

from prepare import set_key, wrapper_runtime_manifest


class CargoManifestTests(unittest.TestCase):
    def test_native_dependencies(self):
        manifest = '''[package]
name = "v8"
[features]
foo = ["dep:optional"]
[dependencies]
base = "1"
[dependencies.optional]
version = "2"
optional = true
[target.'cfg(windows)'.dependencies]
platform = "3"
[target.'cfg(unix)'.dependencies.extra]
version = "4"
[target.'cfg(unix)'.build-dependencies]
source_generator = "5"
[dev-dependencies]
bench = "1"
'''
        result = wrapper_runtime_manifest(manifest)
        for name in ['base', 'optional', 'platform', 'extra']:
            self.assertIn(name, result)
        for name in ['source_generator', 'bench', '[package]']:
            self.assertNotIn(name, result)

    def test_rename_only_selected_table(self):
        manifest = '[package]\nname = "v8"\nauthors = ["upstream"]\n[lib]\nname = "v8"\n'
        self.assertEqual(set_key(manifest, 'package', 'name', 'forgemax-v8'),
                         manifest.replace('name = "v8"', 'name = "forgemax-v8"', 1))


if __name__ == '__main__':
    unittest.main()
