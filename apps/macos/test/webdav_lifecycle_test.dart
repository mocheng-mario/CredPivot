import 'dart:async';
import 'dart:convert';

import 'package:credpivot_macos/agent_bridge.dart';
import 'package:credpivot_macos/sync_monitor.dart';
import 'package:credpivot_macos/sync_scopes.dart';
import 'package:credpivot_macos/webdav_sync.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('credpivot/agent');
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  testWidgets(
      'dispose removes observers and timers and suppresses queued frame notifications',
      (tester) async {
    final calls = <String>[];
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call.method);
      if (call.method == 'agentRequest') {
        return jsonEncode({
          'type': 'ok',
          'payload': {'settings': {}}
        });
      }
      return <String, dynamic>{};
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final ctrl = WebDavSync()..unlocked = true;
    ctrl.start();
    addTearDown(ctrl.stop);
    ctrl.setUnlocked(false); // schedules a post-frame notification
    ctrl.dispose();
    tester.binding.scheduleFrame();
    await tester.pump();
    expect(tester.takeException(), isNull);
    final completedCalls = List<String>.of(calls);
    ctrl.start(); // disposed controllers must not re-register listeners/timers
    ctrl.setUnlocked(true);
    AgentBridge.notifyVaultChanged();
    await tester.pump(const Duration(seconds: 30));
    expect(calls, completedCalls);
    expect(tester.takeException(), isNull);
  });

  testWidgets('a live controller still delivers its queued notification',
      (tester) async {
    messenger.setMockMethodCallHandler(
        channel, (_) async => <String, dynamic>{});
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final ctrl = WebDavSync()..unlocked = true;
    var notifications = 0;
    ctrl.addListener(() => notifications++);
    ctrl.setUnlocked(false);
    expect(notifications, 0);
    tester.binding.scheduleFrame();
    await tester.pump();
    expect(notifications, 1);
    ctrl.dispose();
    await tester.pump();
    expect(tester.takeException(), isNull);
  });

  testWidgets('a current refresh failure is still reported to its caller',
      (tester) async {
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'agentRequest') {
        return jsonEncode({
          'type': 'ok',
          'payload': {'settings': {}}
        });
      }
      if (call.method == 'webdavSettings') {
        throw PlatformException(code: 'synthetic-error');
      }
      return <String, dynamic>{};
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final ctrl = WebDavSync()..unlocked = true;
    await expectLater(
        ctrl.refresh(),
        throwsA(isA<PlatformException>()
            .having((e) => e.code, 'code', 'synthetic-error')));
    ctrl.dispose();
    await tester.pump();
  });

  for (final paused in [
    'app_settings_get',
    'webdavSettings',
    'sync_policy_get',
    'sync_status',
    'syncHostInfo'
  ]) {
    testWidgets('late $paused reply cannot resume a disposed refresh',
        (tester) async {
      final entered = Completer<void>();
      final release = Completer<void>();
      final calls = <String>[];
      final config = {
        'location': 'a' * 64,
        'provider': 'custom',
        'root': 'https://example.invalid/'
      };
      messenger.setMockMethodCallHandler(channel, (call) async {
        final agent = call.method == 'agentRequest';
        final method = agent
            ? (jsonDecode(call.arguments as String) as Map)['type'] as String
            : call.method;
        calls.add(method);
        if (method == paused) {
          entered.complete();
          await release.future;
        }
        final result = switch (method) {
          'app_settings_get' => {'settings': {}},
          'webdavSettings' => config,
          'sync_policy_get' => {'policy': defaultSyncScopes()},
          'sync_status' => {'location': config['location'], 'connected': true},
          'syncHostInfo' => {'sync_host_name': 'Test'},
          'webdavCancel' || 'googleDriveCancelTransfers' => <String, dynamic>{},
          _ => throw StateError('Unexpected operation: $method'),
        };
        return agent ? jsonEncode({'type': 'ok', 'payload': result}) : result;
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      addTearDown(() {
        if (!release.isCompleted) release.complete();
      });
      final ctrl = WebDavSync()..unlocked = true;
      final pending = ctrl.refresh();
      await entered.future;
      ctrl.dispose();
      await tester.pump();
      final stoppedCalls = List<String>.of(calls);
      release.complete();
      await pending;
      tester.binding.scheduleFrame();
      await tester.pump();
      expect(calls, stoppedCalls,
          reason: 'a stale reply must not start another request');
      expect(ctrl.settings, isEmpty);
      expect(ctrl.status, isEmpty);
      expect(ctrl.unlocked, isFalse);
      expect(tester.takeException(), isNull);
    });
  }

  for (final full in [false, true]) {
    testWidgets(
        'disposing during ${full ? 'full sync' : 'version check'} sampling cannot affect a replacement',
        (tester) async {
      final entered = Completer<void>();
      final release = Completer<void>();
      addTearDown(() {
        if (!release.isCompleted) release.complete();
      });
      final controls = <String>[];
      final forbidden = <String>[];
      messenger.setMockMethodCallHandler(channel, (call) async {
        if (call.method == 'webdavCancel' ||
            call.method == 'googleDriveCancelTransfers') {
          controls.add(call.method);
          return <String, dynamic>{};
        }
        forbidden.add(call.method);
        throw StateError('Unexpected data operation: ${call.method}');
      });
      addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
      final monitor = SyncMonitor(sample: (_, step, __) async {
        if (step == 'begin') {
          entered.complete();
          await release.future;
        }
        return null;
      });
      final ctrl = WebDavSync(monitor: monitor)
        ..unlocked = true
        ..settings = {'location': 'a' * 64, 'provider': 'custom'}
        ..status = {'location': 'a' * 64, 'connected': true};
      final pending = full ? ctrl.check() : ctrl.checkVersionOnly();
      await entered.future;
      ctrl.dispose();
      await tester.pump();
      expect(controls.where((v) => v == 'webdavCancel'), hasLength(1));
      final beforeReplacement = List<String>.of(controls);
      final replacement = WebDavSync()..unlocked = true;
      var replacementNotifications = 0;
      replacement.addListener(() => replacementNotifications++);
      ctrl.setUnlocked(true);
      ctrl.stop();
      ctrl.dispose();
      release.complete();
      await pending;
      await tester.pump();
      expect(controls, beforeReplacement,
          reason: 'late old work must not cancel the new transport');
      expect(forbidden, isEmpty);
      expect(replacement.unlocked, isTrue);
      expect(replacementNotifications, 0);
      expect(monitor.rows, isEmpty);
      expect(tester.takeException(), isNull);
      replacement.dispose();
      monitor.dispose();
      await tester.pump();
    });
  }
}
