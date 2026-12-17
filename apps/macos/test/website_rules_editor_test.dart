import 'dart:async';
import 'dart:convert';
import 'package:credpivot_macos/app_presentation.dart';
import 'package:credpivot_macos/credentials_page.dart';
import 'package:credpivot_macos/link_choice.dart';
import 'package:credpivot_macos/totp_editor.dart';
import 'package:credpivot_macos/website_rules_editor.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  const channel = MethodChannel('credpivot/agent');
  final messenger = TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  const matchingSwitch = ValueKey('website-matching-enabled');

  Map<String, dynamic> requestOf(MethodCall call) {
    expect(call.method, 'agentRequest');
    var body = Map<String, dynamic>.from(jsonDecode(call.arguments as String) as Map);
    if (body['type'] == 'partition_request') body = Map<String, dynamic>.from(body['request'] as Map);
    return body;
  }

  String response([Map<String, dynamic> payload = const {}]) => jsonEncode({'type': 'ok', 'payload': payload});

  setUp(() async {
    await AppPresentation.instance.loadCatalog();
    messenger.setMockMethodCallHandler(channel, (_) async => response({'valid': true}));
  });
  tearDown(() => messenger.setMockMethodCallHandler(channel, null));

  Future<void> editor(WidgetTester tester, List<Map<String, dynamic>> rules,
      {bool enabled = true, bool matchingEnabled = true, String emptyMessageKey = 'websiteRules.emptyLogin'}) async {
    var matching = matchingEnabled;
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: SingleChildScrollView(
      child: StatefulBuilder(builder: (_, setLocal) => WebsiteRulesEditor(
        rules: rules, enabled: enabled, matchingEnabled: matching, emptyMessageKey: emptyMessageKey,
        onMatchingChanged: (value) => setLocal(() => matching = value),
      )),
    ))));
    await tester.pumpAndSettle();
  }

  bool switchValue(WidgetTester tester) => tester.widget<SwitchListTile>(find.byKey(matchingSwitch)).value;

  void largeScreen(WidgetTester tester) {
    tester.view.physicalSize = const Size(1200, 1200);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
  }

  testWidgets('empty list stays empty across disable enable and validation', (tester) async {
    final rules = <Map<String, dynamic>>[];
    await editor(tester, rules);
    expect(find.text(tr('websiteRules.emptyLogin')), findsOneWidget);
    for (final expected in [false, true, false]) {
      await tester.tap(find.byKey(matchingSwitch));
      await tester.pumpAndSettle();
      expect(switchValue(tester), expected);
      expect(rules, isEmpty);
      expect(await websiteRulesError(rules, matchingEnabled: expected), isNull);
    }
    expect(tester.takeException(), isNull);
  });

  testWidgets('toggle and reopen preserve every URL mode and ID verbatim', (tester) async {
    final rules = <Map<String, dynamic>>[
      {'id': 'exact', 'uri': ' https://example.invalid/path ', 'match_mode': 'exact_origin'},
      {'id': 'wild', 'uri': 'https://*.example.invalid', 'match_mode': 'wildcard'},
      {'id': 'regex', 'uri': r'https://(login|sso)\.example\.invalid', 'match_mode': 'regex'},
      {'id': 'legacy', 'uri': 'legacy.invalid', 'match_mode': 'bitwarden_default'},
      {'id': 'never', 'uri': 'keep.invalid', 'match_mode': 'never'},
      {'id': 'imported', 'uri': 'original value', 'match_mode': 'unsupported_import'},
      {'id': 'paused', 'uri': 'keep.invalid', 'match_mode': 'inactive_exact_origin'},
    ];
    final original = jsonEncode(rules);
    await editor(tester, rules);
    await tester.tap(find.byKey(matchingSwitch));
    await tester.pumpAndSettle();
    expect(switchValue(tester), isFalse);
    expect(jsonEncode(rules), original);
    await tester.pumpWidget(const SizedBox.shrink());
    final reopened = (jsonDecode(original) as List).map((r) => Map<String, dynamic>.from(r as Map)).toList();
    await editor(tester, reopened, matchingEnabled: false);
    expect(switchValue(tester), isFalse);
    await tester.tap(find.byKey(matchingSwitch));
    await tester.pumpAndSettle();
    expect(switchValue(tester), isTrue);
    expect(jsonEncode(reopened), original);
    expect(find.byKey(const ValueKey('restore-website-rule-imported')), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('deleting the final rule permits saving without changing the switch', (tester) async {
    final rules = [newWebsiteRule('example.invalid')];
    await editor(tester, rules);
    await tester.tap(find.byTooltip(tr('websiteRules.build.text.item4')));
    await tester.pumpAndSettle();
    expect(rules, isEmpty);
    expect(switchValue(tester), isTrue);
    expect(await websiteRulesError(rules), isNull);
    expect(find.byKey(matchingSwitch), findsOneWidget);
  });

  testWidgets('busy save state cannot change the switch or rules', (tester) async {
    final rules = [newWebsiteRule('example.invalid')];
    final original = Map<String, dynamic>.from(rules.single);
    await editor(tester, rules, enabled: false);
    expect(tester.widget<SwitchListTile>(find.byKey(matchingSwitch)).onChanged, isNull);
    expect(rules.single, original);
  });

  testWidgets('adding a rule while disabled does not turn matching back on', (tester) async {
    final rules = <Map<String, dynamic>>[];
    await editor(tester, rules, matchingEnabled: false);
    await tester.tap(find.text(tr('websiteRules.build.text.item9')));
    await tester.pumpAndSettle();
    expect(rules, hasLength(1));
    expect(rules.single['match_mode'], 'exact_origin');
    expect(switchValue(tester), isFalse);
  });

  testWidgets('legacy per-rule pause still retains its mode for explicit restore', (tester) async {
    final rules = [{'id': 'row', 'uri': r'^https://example\.invalid$', 'match_mode': 'regex'}];
    await editor(tester, rules);
    await tester.tap(find.byType(DropdownButtonFormField<String>));
    await tester.pumpAndSettle();
    await tester.tap(find.text(tr('websiteRules.Function.text')).last);
    await tester.pumpAndSettle();
    expect(rules.single['match_mode'], 'inactive_regex');
    await tester.tap(find.byKey(const ValueKey('restore-website-rule-row')));
    await tester.pumpAndSettle();
    expect(rules.single['match_mode'], 'regex');
    expect(tester.takeException(), isNull);
  });

  testWidgets('switch changes invalidate a pending match result without rewriting rules', (tester) async {
    final pending = Completer<String>();
    messenger.setMockMethodCallHandler(channel, (call) {
      final action = requestOf(call)['action'] as Map;
      expect(action['action'], 'website_settings_test');
      expect(action['website_matching_enabled'], isTrue);
      return pending.future;
    });
    final rules = [newWebsiteRule('example.invalid')];
    await editor(tester, rules);
    await tester.enterText(find.byType(TextField).last, 'https://example.invalid');
    await tester.pump();
    await tester.tap(find.text(tr('websiteRules.build.text.item12')));
    await tester.pump();
    await tester.tap(find.byKey(matchingSwitch));
    await tester.pump();
    pending.complete(response({
      'matched': true, 'origin': 'https://example.invalid', 'results': [{'matched': true}],
    }));
    await tester.pumpAndSettle();
    expect(switchValue(tester), isFalse);
    expect(rules.single['match_mode'], 'exact_origin');
    expect(find.text(tr('websiteRules.test.result', args: {
      'result': tr('websiteRules.labels.text'), 'origin': 'https://example.invalid',
    })), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('empty-list switch fits a narrow screen', (tester) async {
    tester.view.physicalSize = const Size(320, 640);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await editor(tester, []);
    await tester.tap(find.byKey(matchingSwitch));
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });

  testWidgets('MFA empty rules explain linked-account behavior separately', (tester) async {
    await editor(tester, [], emptyMessageKey: 'websiteRules.emptyMfa');
    expect(find.text(tr('websiteRules.emptyMfa')), findsOneWidget);
    expect(find.text(tr('websiteRules.emptyLogin')), findsNothing);
  });

  for (final matching in [true, false]) {
    testWidgets('new login saves an actually empty list with matching=$matching', (tester) async {
      Map<String, dynamic>? savedRequest;
      messenger.setMockMethodCallHandler(channel, (call) async {
        final request = requestOf(call);
        if (request['type'] == 'credential_save_website') {
          savedRequest = request;
          return response({'credential': {'id': 'fixture'}});
        }
        return response({'items': [], 'credentials': [], 'groups': [], 'valid': true});
      });
      largeScreen(tester);
      bool? saved;
      await tester.pumpWidget(MaterialApp(home: Scaffold(body: Builder(builder: (context) =>
        TextButton(onPressed: () async { saved = await showLoginEditor(context); }, child: const Text('Open fixture')),
      ))));
      await tester.tap(find.text('Open fixture'));
      await tester.pumpAndSettle();
      expect(find.byTooltip(tr('websiteRules.build.text.item4')), findsNothing);
      if (!matching) {
        await tester.ensureVisible(find.byKey(matchingSwitch));
        await tester.tap(find.byKey(matchingSwitch));
        await tester.pumpAndSettle();
      }
      await tester.tap(find.text(tr('common.save')));
      await tester.pumpAndSettle();
      expect(saved, isTrue);
      expect(savedRequest?['origin'], '');
      expect(savedRequest?['website_rules'], isEmpty);
      expect(savedRequest?['website_matching_enabled'], matching);
      expect(tester.takeException(), isNull);
    });
  }

  testWidgets('typing website rules keeps unrelated link widgets and saves the latest rule', (tester) async {
    // 输入规则只更新规则组件；不应反复创建 MFA、SSH、通行密钥选择控件。
    Map<String, dynamic>? savedRequest;
    var validations = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      final request = requestOf(call);
      if (request['type'] == 'credential_save_website') savedRequest = request;
      if ((request['action'] as Map?)?['action'] == 'website_settings_test') validations++;
      return response({'items': [], 'credentials': [], 'groups': [], 'valid': true});
    });
    largeScreen(tester);
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: Builder(builder: (context) =>
      TextButton(onPressed: () => showLoginEditor(context), child: const Text('Open fixture')),
    ))));
    await tester.tap(find.text('Open fixture'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text(tr('websiteRules.build.text.item9')));
    await tester.tap(find.text(tr('websiteRules.build.text.item9')));
    await tester.pumpAndSettle();
    final before = tester.widgetList<LinkChoice>(find.byType(LinkChoice)).toList();
    expect(before, hasLength(3));
    final uri = find.descendant(of: find.byType(WebsiteRulesEditor), matching: find.byType(TextFormField));
    for (var i = 0; i < 10; i++) {
      await tester.enterText(uri, 'https://example.invalid/$i');
      await tester.pump();
      final after = tester.widgetList<LinkChoice>(find.byType(LinkChoice)).toList();
      for (var j = 0; j < before.length; j++) { expect(identical(before[j], after[j]), isTrue); }
    }
    expect(validations, 0);
    await tester.tap(find.text(tr('common.save')));
    await tester.pumpAndSettle();
    expect(validations, 1);
    expect((savedRequest?['website_rules'] as List).single['uri'], 'https://example.invalid/9');
    expect(savedRequest?['website_matching_enabled'], isTrue);
    expect(tester.takeException(), isNull);
  });

  testWidgets('editing a rule clears the parent validation error and allows a corrected save', (tester) async {
    var validations = 0;
    Map<String, dynamic>? savedRequest;
    messenger.setMockMethodCallHandler(channel, (call) async {
      final request = requestOf(call);
      if ((request['action'] as Map?)?['action'] == 'website_settings_test' && ++validations == 1) {
        return jsonEncode({'type': 'err', 'code': 'fixture_error', 'message': 'Fixture invalid rule'});
      }
      if (request['type'] == 'credential_save_website') savedRequest = request;
      return response({'items': [], 'credentials': [], 'groups': [], 'valid': true});
    });
    largeScreen(tester);
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: Builder(builder: (context) =>
      TextButton(onPressed: () => showLoginEditor(context), child: const Text('Open fixture')),
    ))));
    await tester.tap(find.text('Open fixture'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text(tr('websiteRules.build.text.item9')));
    await tester.tap(find.text(tr('websiteRules.build.text.item9')));
    await tester.pumpAndSettle();
    final uri = find.descendant(of: find.byType(WebsiteRulesEditor), matching: find.byType(TextFormField));
    await tester.enterText(uri, 'invalid fixture');
    await tester.tap(find.text(tr('common.save')));
    await tester.pumpAndSettle();
    expect(find.text('Fixture invalid rule'), findsOneWidget);
    expect(savedRequest, isNull);
    await tester.enterText(uri, 'https://example.invalid/corrected');
    await tester.pumpAndSettle();
    expect(find.text('Fixture invalid rule'), findsNothing);
    await tester.tap(find.text(tr('common.save')));
    await tester.pumpAndSettle();
    expect(validations, 2);
    expect((savedRequest?['website_rules'] as List).single['uri'], 'https://example.invalid/corrected');
    expect(tester.takeException(), isNull);
  });

  testWidgets('changing only the switch participates in login discard confirmation', (tester) async {
    messenger.setMockMethodCallHandler(channel, (_) async => response({'items': [], 'groups': [], 'credentials': []}));
    largeScreen(tester);
    bool? saved;
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: Builder(builder: (context) =>
      TextButton(onPressed: () async { saved = await showLoginEditor(context); }, child: const Text('Open fixture')),
    ))));
    await tester.tap(find.text('Open fixture'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.byKey(matchingSwitch));
    await tester.tap(find.byKey(matchingSwitch));
    await tester.pumpAndSettle();
    await tester.tap(find.text(tr('common.cancel')));
    await tester.pumpAndSettle();
    expect(saved, isNull);
    expect(find.text(tr('confirmation.confirmDiscardChanges.text')), findsOneWidget);
    await tester.tap(find.text(tr('confirmation.confirmDiscardChanges.text.item4')));
    await tester.pumpAndSettle();
    expect(saved, isFalse);
    expect(tester.takeException(), isNull);
  });

  testWidgets('MFA editor reopens and saves disabled empty rules without a placeholder', (tester) async {
    Map<String, dynamic>? saved;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'authenticateTouchId') return true;
      final body = requestOf(call);
      final action = body['action'] as Map?;
      if (action?['action'] == 'totp_update_website') saved = Map<String, dynamic>.from(action!);
      if (body['type'] == 'totp_reveal') return response({'reveal': {
        'issuer': 'fixture', 'account': 'fixture', 'otpauth_uri': 'otpauth://totp/fixture?secret=JBSWY3DPEHPK3PXP',
        'website_rules': [], 'website_matching_enabled': false, 'pending_website_rules': [], 'current_revision': 'fixture-revision',
      }});
      return response({'groups': [], 'valid': true, 'issuer': 'fixture', 'account': 'fixture',
        'algorithm': 'SHA1', 'digits': 6, 'period': 30, 'extra_parameters': {}, 'warnings': []});
    });
    largeScreen(tester);
    await tester.pumpWidget(MaterialApp(home: Scaffold(body: Builder(builder: (context) => TextButton(
      onPressed: () => showTotpEditor(context, existing: {'id': 'mfa', 'issuer': 'fixture', 'account': 'fixture'}),
      child: const Text('Open fixture'),
    )))));
    await tester.tap(find.text('Open fixture'));
    await tester.pumpAndSettle();
    expect(switchValue(tester), isFalse);
    expect(find.byTooltip(tr('websiteRules.build.text.item4')), findsNothing);
    await tester.tap(find.text(tr('common.save')));
    await tester.pumpAndSettle();
    expect(find.text(tr('auth.confirm.title')), findsOneWidget);
    await tester.tap(find.text(tr('common.continue')));
    await tester.pumpAndSettle();
    expect(saved?['website_matching_enabled'], isFalse);
    expect(saved?['website_rules'], isEmpty);
    expect(tester.takeException(), isNull);
  });
}
