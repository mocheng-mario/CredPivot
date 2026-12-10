import 'dart:convert';
import 'package:credpivot_macos/app_presentation.dart';
import 'package:credpivot_macos/vault_transfer_tools.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('credpivot/agent');
  setUp(() => AppPresentation.instance.loadCatalog());

  for (final method in ['master_password', 'recovery_key']) {
    testWidgets('rehearses using only the selected $method and never opens a vault', (tester) async {
      final operations = <String>[];
      final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'pickOpenFile') return '/synthetic/input.ovb';
        expect(call.method, 'agentRequest');
        final body = jsonDecode(call.arguments as String) as Map;
        operations.add(body['type'] as String);
        expect(body['ovb_path'], '/synthetic/input.ovb');
        expect(body['credential'], {method: 'fixture-only'});
        expect(body.containsKey('target_dir'), isFalse);
        return jsonEncode({'type': 'ok', 'payload': {'restored': true, 'method': method}});
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      String? outcome;
      await tester.pumpWidget(MaterialApp(home: Builder(builder: (context) =>
        Scaffold(body: TextButton(onPressed: () async {
          outcome = await rehearseOvbBackup(context, isUnlocked: () => true);
        }, child: const Text('trial'))))));
      await tester.tap(find.text('trial'));
      await tester.pumpAndSettle();
      if (method == 'recovery_key') {
        await tester.tap(find.byType(CheckboxListTile));
        await tester.pumpAndSettle();
      }
      await tester.enterText(find.byType(TextFormField), 'fixture-only');
      await tester.tap(find.widgetWithText(FilledButton, tr('vaultTransfer.rehearseRun')));
      await tester.pumpAndSettle();
      expect(operations, ['vault_rehearse_ovb']);
      expect(outcome, method == 'master_password' ? 'vaultTransfer.rehearsePasswordOK' : 'vaultTransfer.rehearseKeyOK');
    });
  }
}
