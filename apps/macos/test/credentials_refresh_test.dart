import 'dart:async';
import 'dart:convert';

import 'package:credpivot_macos/agent_bridge.dart';
import 'package:credpivot_macos/app_presentation.dart';
import 'package:credpivot_macos/credential_group_ui.dart';
import 'package:credpivot_macos/credentials_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('credpivot/agent');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  final requests = <Map<String, dynamic>>[];
  Future<String> Function(Map<String, dynamic>)? reply;

  String response([Map<String, dynamic> payload = const {}]) =>
      jsonEncode({'type': 'ok', 'payload': payload});
  String emptyResponse() => response({
    'items': [], 'groups': [], 'credentials': [], 'sites': {}, 'order': 'updated',
  });
  Map<String, dynamic> login(String id, {String? title, String revision = 'revision-1'}) => {
    'id': id, 'item_id': 'item-$id', 'title': title ?? id,
    'origin': 'https://example.invalid', 'username': 'fixture',
    'current_revision': revision,
  };
  List<Map<String, dynamic>> calls(String type) =>
      requests.where((r) => r['type'] == type).toList();
  Finder loginList() => find.byWidgetPredicate((w) => w is CredentialBatchList && w.scope == 'login');
  CredentialBatchList list(WidgetTester tester) => tester.widget<CredentialBatchList>(loginList());
  Finder search() => find.descendant(of: loginList(), matching: find.byType(TextField));

  Completer<String> pendingResponse() {
    final pending = Completer<String>();
    addTearDown(() {
      if (!pending.isCompleted) pending.complete(emptyResponse());
    });
    return pending;
  }

  Future<void> open(WidgetTester tester) async {
    tester.view.physicalSize = const Size(1440, 1000);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(const MaterialApp(home: Scaffold(body: CredentialsTab(unlocked: true))));
    await tester.pump();
  }

  setUp(() async {
    requests.clear();
    reply = null;
    AgentBridge.activePartitionId = AgentBridge.personalPartitionId;
    await AppPresentation.instance.loadCatalog();
    messenger.setMockMethodCallHandler(channel, (call) async {
      expectSync(call.method, 'agentRequest');
      final wire = Map<String, dynamic>.from(jsonDecode(call.arguments as String) as Map);
      final request = wire['type'] == 'partition_request'
          ? Map<String, dynamic>.from(wire['request'] as Map) : wire;
      requests.add({...request, 'fixture_partition': wire['partition_id']});
      return reply == null ? emptyResponse() : await reply!(request);
    });
  });
  tearDown(() {
    messenger.setMockMethodCallHandler(channel, null);
    AgentBridge.activePartitionId = AgentBridge.personalPartitionId;
  });

  testWidgets('20 overlapping changes keep one in-flight query and one latest refresh', (tester) async {
    // 首轮停在账号分页；20 次变更只能使它失效，不能启动 20 套并行目录查询。
    final pending = pendingResponse();
    var inFlight = 0;
    var maxInFlight = 0;
    reply = (request) async {
      if (request['type'] != 'credential_list') return emptyResponse();
      inFlight++;
      if (inFlight > maxInFlight) maxInFlight = inFlight;
      try {
        if (calls('credential_list').length == 1) return await pending.future;
        return response({'items': [login('latest', revision: 'revision-2')]});
      } finally { inFlight--; }
    };
    await open(tester);
    for (var i = 0; i < 20; i++) { AgentBridge.notifyVaultChanged(); }
    await tester.pump();
    expect(calls('credential_list'), hasLength(1));
    expect(maxInFlight, 1);

    // 满页响应通常还会触发下一页；失效后必须直接停止，再读取最新版本。
    pending.complete(response({'items': List.generate(200, (i) => login('old-$i'))}));
    await tester.pumpAndSettle();
    expect(calls('credential_list').map((r) => r['offset']), [0, 0]);
    expect(maxInFlight, 1);
    for (final type in ['credential_group_list', 'totp_list', 'ssh_key_list', 'passkey_list', 'passkey_sites_get']) {
      expect(calls(type), hasLength(1), reason: '$type must only belong to the latest refresh');
    }
    expect(list(tester).items.map((r) => r['id']), ['latest']);
    expect(list(tester).items.single['current_revision'], 'revision-2');
    expect(list(tester).toolbar!.onAdd, isNotNull);
    expect(tester.takeException(), isNull);
  });

  testWidgets('search debounce discards queued refreshes and only loads the last query', (tester) async {
    final pending = pendingResponse();
    reply = (request) async {
      if (request['type'] != 'credential_list') return emptyResponse();
      if (calls('credential_list').length == 1) return pending.future;
      return response({'items': [login('latest', title: 'beta latest')]});
    };
    await open(tester);
    AgentBridge.notifyVaultChanged();
    await tester.enterText(search(), 'alpha');
    await tester.pump(const Duration(milliseconds: 150));
    await tester.enterText(search(), 'beta');
    await tester.pump(const Duration(milliseconds: 249));
    expect(calls('credential_list'), hasLength(1));

    // 旧请求此时返回，也不能绕过最后一次输入尚未结束的 250ms 防抖。
    pending.complete(response({'items': List.generate(200, (i) => login('old-$i'))}));
    await tester.pump();
    expect(calls('credential_list'), hasLength(1));
    await tester.pump(const Duration(milliseconds: 1));
    await tester.pumpAndSettle();
    expect(calls('credential_list').map((r) => r['query']), [null, 'beta']);
    expect(calls('credential_list').map((r) => r['offset']), [0, 0]);
    expect(list(tester).items.map((r) => r['id']), ['latest']);
    expect(tester.takeException(), isNull);
  });

  const catalogStages = ['credential_group_list', 'totp_list', 'ssh_key_list', 'passkey_list', 'passkey_sites_get'];
  for (final heldStage in catalogStages) {
    testWidgets('stale refresh stops after $heldStage without loading later catalogs', (tester) async {
      // 分别停在每个 await 边界，使旧刷新失效，验证后续请求只来自最终有效刷新。
      final pending = pendingResponse();
      reply = (request) async {
        final type = request['type'];
        if (type == 'credential_list') {
          return response({'items': [login(calls('credential_list').length == 1 ? 'old' : 'latest')]});
        }
        if (type == heldStage && calls(heldStage).length == 1) return pending.future;
        return emptyResponse();
      };
      await open(tester);
      await tester.pumpAndSettle();
      expect(calls(heldStage), hasLength(1));
      AgentBridge.notifyVaultChanged();
      await tester.pump();
      expect(calls('credential_list'), hasLength(1));
      pending.complete(emptyResponse());
      await tester.pumpAndSettle();
      expect(calls('credential_list'), hasLength(2));
      final heldIndex = catalogStages.indexOf(heldStage);
      for (var i = 0; i < catalogStages.length; i++) {
        expect(calls(catalogStages[i]), hasLength(i <= heldIndex ? 2 : 1), reason: catalogStages[i]);
      }
      expect(list(tester).items.map((r) => r['id']), ['latest']);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('unmount stops pagination and catalog requests and removes the listener', (tester) async {
    final pending = pendingResponse();
    reply = (request) async {
      if (request['type'] == 'credential_list') return pending.future;
      return emptyResponse();
    };
    await open(tester);
    await tester.pumpWidget(const SizedBox.shrink());
    final countAfterDispose = requests.length;
    pending.complete(response({'items': List.generate(200, (i) => login('old-$i'))}));
    AgentBridge.notifyVaultChanged();
    await tester.pumpAndSettle();
    expect(requests, hasLength(countAfterDispose));
    expect(calls('credential_list'), hasLength(1));
    expect(calls('credential_group_list'), isEmpty);
    expect(tester.takeException(), isNull);
  });

  testWidgets('legacy pagination returns all 201 records without duplicates in the requested partition', (tester) async {
    reply = (request) async {
      expectSync(request['type'], 'credential_list');
      final offset = request['offset'] as int;
      return response({'items': offset == 0
          ? List.generate(200, (i) => login('row-$i'))
          : [login('row-199'), login('row-200')]});
    };
    final result = await AgentBridge.listCredentials(null, 'fixture-partition');
    expect(result.map((r) => r['id']), List.generate(201, (i) => 'row-$i'));
    expect(calls('credential_list').map((r) => r['offset']), [0, 200]);
    expect(calls('credential_list').every((r) => r['fixture_partition'] == 'fixture-partition'), isTrue);
  });

  testWidgets('a failed refresh releases the queue and a later change can load successfully', (tester) async {
    reply = (request) async {
      if (request['type'] != 'credential_list') return emptyResponse();
      if (calls('credential_list').length == 1) {
        return jsonEncode({'type': 'err', 'code': 'fixture_error', 'message': 'Fixture load failure'});
      }
      return response({'items': [login('recovered')]});
    };
    await open(tester);
    await tester.pumpAndSettle();
    expect(list(tester).toolbar!.onAdd, isNotNull);
    expect(find.text('Fixture load failure'), findsWidgets);
    AgentBridge.notifyVaultChanged();
    await tester.pumpAndSettle();
    expect(calls('credential_list'), hasLength(2));
    expect(list(tester).items.map((r) => r['id']), ['recovered'],
      reason: 'Requests: ${requests.map((r) => r['type']).join(', ')}; add enabled: ${list(tester).toolbar!.onAdd != null}');
    expect(list(tester).toolbar!.onAdd, isNotNull);
    expect(find.text('Fixture load failure'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}
