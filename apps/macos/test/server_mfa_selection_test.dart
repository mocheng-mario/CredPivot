import 'dart:convert';
import 'package:credpivot_macos/app_presentation.dart';
import 'package:credpivot_macos/server_login_page.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() => AppPresentation.instance.loadCatalog());
  final server = <String, dynamic>{'id': 'server', 'linked_login_id': 'login', 'partition_id': 'personal'};
  final login = <String, dynamic>{'id': 'login', 'username': 'fixture', 'linked_mfa_ids': ['mfa-a'], 'partition_id': 'personal'};
  final mfas = <Map<String, dynamic>>[
    {'id': 'mfa-a', 'issuer': 'fixture-a', 'partition_id': 'personal'},
    {'id': 'mfa-b', 'issuer': 'fixture-b', 'partition_id': 'personal'},
  ];

  test('empty server choice inherits exactly one linked account MFA', () {
    expect(resolveServerMfaId(server, [login], mfas), 'mfa-a');
  });
  test('explicit server choice has priority over account inheritance', () {
    expect(resolveServerMfaId({...server, 'linked_totp_id': 'mfa-b'},
      [{...login, 'linked_mfa_ids': ['mfa-a', 'mfa-b']}], mfas), 'mfa-b');
  });
  test('none or multiple account MFAs are not guessed', () {
    for (final ids in [<String>[], ['mfa-a', 'mfa-b']]) {
      expect(resolveServerMfaId(server, [{...login, 'linked_mfa_ids': ids}], mfas), isNull);
    }
  });
  test('stale explicit selection does not fall back to a different MFA', () {
    expect(resolveServerMfaId({...server, 'linked_totp_id': 'missing'}, [login], mfas), isNull);
    expect(resolveServerMfaId({...server, 'linked_totp_id': 'mfa-b'}, [login], mfas), isNull);
  });
  test('unavailable cross-partition or missing source is not used for copying', () {
    expect(resolveServerMfaId({...server, 'unavailable': true}, [login], mfas), isNull);
    expect(resolveServerMfaId({...server, 'partition_id': 'other'}, [login], mfas), isNull);
    expect(resolveServerMfaId(server, [login], [{...mfas.first, 'partition_id': 'other'}]), isNull);
    expect(resolveServerMfaId(server, [], mfas), isNull);
    expect(resolveServerMfaId(server, [login], []), isNull);
  });
  test('standalone connections do not inherit MFA from an unrelated account', () {
    final standalone = {...server, 'linked_login_id': null};
    expect(resolveServerMfaId(standalone, [login], mfas), isNull);
    expect(resolveServerMfaId({...standalone, 'linked_totp_id': 'mfa-a'}, [login], mfas), 'mfa-a');
  });

  testWidgets('editor labels automatic inheritance clearly and does not persist a resolved override', (tester) async {
    const channel = MethodChannel('credpivot/agent');
    final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    Map<String, dynamic>? saved;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'authenticateTouchId') return true;
      expect(call.method, 'agentRequest');
      var body = Map<String, dynamic>.from(jsonDecode(call.arguments as String) as Map);
      if (body['type'] == 'partition_request') body = Map<String, dynamic>.from(body['request'] as Map);
      if (body['type'] == 'server_profile_update') saved = body;
      return jsonEncode({'type': 'ok', 'payload': {
        'items': body['type'] == 'credential_list' ? [login] : body['type'] == 'totp_list' ? mfas : [],
        'item': {'id': 'server'}, 'groups': [],
      }});
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    tester.view.physicalSize = const Size(1200, 1200);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: Builder(builder: (context) => TextButton(
      onPressed: () => showServerProfileEditor(context, existing: {
        ...server, 'current_revision': 'fixture-revision', 'label': 'fixture', 'host': 'example.invalid', 'port': 22,
      }), child: const Text('Open fixture'),
    )))));
    await tester.tap(find.text('Open fixture'));
    await tester.pumpAndSettle();
    expect(find.text(tr('server.mfa.inherit')), findsWidgets);
    final field = tester.widget<DropdownButtonFormField<String?>>(find.byKey(const ValueKey('server-mfa-selection')));
    expect(field.initialValue, isNull);
    expect(saved, isNull);
    await tester.tap(find.text(tr('common.save')));
    await tester.pumpAndSettle();
    expect(saved, isNull);
    expect(find.text(tr('auth.confirm.title')), findsOneWidget);
    await tester.tap(find.text(tr('common.continue')));
    await tester.pumpAndSettle();
    expect(saved, isNotNull);
    expect(saved!['linked_login_id'], 'login');
    expect(saved!['linked_totp_id'], '');
    expect(tester.takeException(), isNull);
  });
}
