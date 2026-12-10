import 'dart:async';
import 'dart:convert';
import 'package:credpivot_macos/agent_bridge.dart';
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
        if (body['type'] == 'status') return jsonEncode({'type':'ok','payload':{'unlocked':true,'vault_lock_generation':7}});
        operations.add(body['type'] as String);
        expect(body['vault_lock_generation'], 7);
        expect(body['ovb_path'], '/synthetic/input.ovb');
        expect(body['credential'], {method: 'fixture-only'});
        expect(body.containsKey('target_dir'), isFalse);
        return jsonEncode({'type': 'ok', 'payload': {'restored': true, 'method': method}});
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      await AgentBridge.request({'type':'status'});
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

  test('Android picker hands back an opaque ticket and releases it through native code', () async {
    final calls = <String>[];
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      if (call.method == 'pickRehearsalOvb') {
        expect(call.arguments, {'ovb_limit_bytes': 256 << 20});
        return 'synthetic-ticket';
      }
      expect(call.method, 'releaseRehearsalInput');
      expect(call.arguments, 'synthetic-ticket');
      return null;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final ticket = await AgentBridge.pickAndroidRehearsalInput(256 << 20);
    await AgentBridge.releaseRehearsalInput(ticket!);
    expect(calls, ['pickRehearsalOvb', 'releaseRehearsalInput']);
  });

  test('an old result cannot become success after lock and unlock', () async {
    final pending = Completer<String>(), entered = Completer<void>();
    var generation = 10;
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      final body = jsonDecode(call.arguments as String) as Map;
      if (body['type'] == 'status') return jsonEncode({'type':'ok','payload':{'unlocked':true,'vault_lock_generation':generation}});
      expect(body['vault_lock_generation'],10); entered.complete(); return pending.future;
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    await AgentBridge.request({'type':'status'});
    final old = AgentBridge.rehearseOvb('/fixture.ovb','fake',useRecovery:false);
    await entered.future;
    AgentBridge.cancelVaultOperations();
    generation = 11; await AgentBridge.request({'type':'status'});
    final check = expectLater(old, throwsA(isA<AgentException>().having((e) => e.code,'code','rehearsal_cancelled')));
    pending.complete(jsonEncode({'type':'ok','payload':{'restored':true,'method':'master_password'}}));
    await check;
  });
}
