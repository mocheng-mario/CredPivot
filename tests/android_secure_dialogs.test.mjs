import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

const root = new URL('../apps/macos/android/app/src/main/kotlin/com/credpivot/android/', import.meta.url);

// Source-order guard, not a substitute for device screenshot/recents testing.
// Check every sensitive AlertDialog in these three authentication/credential activities.
for (const [file, expectedDialogs] of [
  ['VaultAuthentication.kt', 1], ['AutofillActivity.kt', 2], ['PasskeyActivity.kt', 2],
]) {
  test(`${file}: sensitive dialogs are secure before their first show`, async () => {
    const source = await readFile(new URL(file, root), 'utf8');
    const dialogs = source.split('AlertDialog.Builder(').slice(1);
    assert.equal(dialogs.length, expectedDialogs, 'review new dialogs before updating this count');
    for (const dialog of dialogs) {
      const create = dialog.indexOf('.create()');
      const secure = dialog.indexOf('addFlags(WindowManager.LayoutParams.FLAG_SECURE)');
      const show = dialog.search(/\bshow\(\)/);
      assert.ok(create >= 0 && secure > create && show > secure,
        'create the dialog, set FLAG_SECURE, then show it');
    }
  });
}
